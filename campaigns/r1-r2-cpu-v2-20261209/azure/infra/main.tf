terraform {
  required_version = ">= 1.9.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.15"
    }
  }
}

provider "azurerm" {
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  features {}
}

locals {
  location   = "eastus2"
  campaign   = "runtimeguard-r1r2-cpu-v2-20261209"
  group_name = "rg-${local.campaign}"
  nodes = {
    control-plane = { size = "Standard_D4s_v7", private_ip = "10.44.1.10" }
    worker-a      = { size = "Standard_D8s_v7", private_ip = "10.44.1.20" }
    worker-b      = { size = "Standard_D8s_v7", private_ip = "10.44.1.21" }
    pilot         = { size = "Standard_D4s_v7", private_ip = "10.44.1.30" }
  }
  tags = {
    campaign = local.campaign
    purpose  = "Computers-and-Security-COSE-D-26-06001"
  }
}

resource "azurerm_resource_group" "campaign" {
  name     = local.group_name
  location = local.location
  tags     = local.tags
}

resource "azurerm_virtual_network" "campaign" {
  name                = "runtimeguard-vnet"
  resource_group_name = azurerm_resource_group.campaign.name
  location            = local.location
  address_space       = ["10.44.0.0/16"]
  tags                = local.tags
}

resource "azurerm_subnet" "campaign" {
  name                            = "runtimeguard-nodes"
  resource_group_name             = azurerm_resource_group.campaign.name
  virtual_network_name            = azurerm_virtual_network.campaign.name
  address_prefixes                = ["10.44.1.0/24"]
  default_outbound_access_enabled = false
}

resource "azurerm_network_security_group" "campaign" {
  name                = "runtimeguard-nsg"
  resource_group_name = azurerm_resource_group.campaign.name
  location            = local.location
  tags                = local.tags

  security_rule {
    name                       = "SSHToPilotOnly"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = var.operator_ssh_cidr
    destination_address_prefix = "${local.nodes.pilot.private_ip}/32"
  }

  security_rule {
    name                       = "ClusterSubnet"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = azurerm_subnet.campaign.address_prefixes[0]
    destination_address_prefix = azurerm_subnet.campaign.address_prefixes[0]
  }

  security_rule {
    name                       = "DenyOtherIngress"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "campaign" {
  subnet_id                 = azurerm_subnet.campaign.id
  network_security_group_id = azurerm_network_security_group.campaign.id
}

# Standard public IPv4 provides explicit outbound access to package and
# container registries. The NSG permits public ingress only to the pilot SSH.
resource "azurerm_public_ip" "node" {
  for_each            = local.nodes
  name                = "runtimeguard-${each.key}-public"
  resource_group_name = azurerm_resource_group.campaign.name
  location            = local.location
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = merge(local.tags, { role = each.key })
}

resource "azurerm_network_interface" "node" {
  for_each            = local.nodes
  name                = "runtimeguard-${each.key}-nic"
  resource_group_name = azurerm_resource_group.campaign.name
  location            = local.location
  tags                = merge(local.tags, { role = each.key })

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.campaign.id
    private_ip_address_allocation = "Static"
    private_ip_address            = each.value.private_ip
    public_ip_address_id          = azurerm_public_ip.node[each.key].id
  }
  depends_on = [azurerm_subnet_network_security_group_association.campaign]
}

resource "azurerm_linux_virtual_machine" "node" {
  for_each                        = local.nodes
  name                            = "runtimeguard-${each.key}"
  resource_group_name             = azurerm_resource_group.campaign.name
  location                        = local.location
  size                            = each.value.size
  disk_controller_type            = "NVMe"
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.node[each.key].id]
  tags                            = merge(local.tags, { role = each.key })

  admin_ssh_key {
    username   = var.admin_username
    public_key = var.ssh_public_key
  }

  os_disk {
    name                 = "runtimeguard-${each.key}-os"
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
    disk_size_gb         = 64
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts-gen2"
    version   = var.ubuntu_image_version
  }
}

output "resource_group" {
  value = azurerm_resource_group.campaign.name
}
output "private_addresses" {
  value = { for role, node in local.nodes : role => node.private_ip }
}
output "pilot_public_ip" {
  value     = azurerm_public_ip.node["pilot"].ip_address
  sensitive = true
}
