variable "subscription_id" {
  type        = string
  description = "Explicit subscription ID checked against Azure CLI before creating resources."
  sensitive   = true
}

variable "operator_ssh_cidr" {
  type        = string
  description = "Single workstation IPv4 /32 allowed to reach SSH on the pilot VM."
  sensitive   = true
  validation {
    condition     = can(cidrnetmask(var.operator_ssh_cidr)) && endswith(var.operator_ssh_cidr, "/32")
    error_message = "Use a single workstation IPv4 /32."
  }
}

variable "ssh_public_key" {
  type        = string
  description = "Public SSH key for the campaign. Keep its private counterpart outside this tree."
}

variable "ubuntu_image_version" {
  type        = string
  description = "One exact Ubuntu 22.04 LTS Gen2 image version shared by all four VMs."
  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", var.ubuntu_image_version))
    error_message = "Select an exact Marketplace image version rather than an alias."
  }
}

variable "admin_username" {
  type    = string
  default = "rgpilot"
}
