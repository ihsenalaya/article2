#!/usr/bin/env python3
"""Validate the Azure plan from terraform show -json and emit its public inventory."""
from collections import Counter
import json
import sys

from deallocate import CAMPAIGN, EXPECTED, GROUP

PLAN_TYPES = {
    "azurerm_resource_group": 1,
    "azurerm_virtual_network": 1,
    "azurerm_subnet": 1,
    "azurerm_network_security_group": 1,
    "azurerm_subnet_network_security_group_association": 1,
    "azurerm_public_ip": 4,
    "azurerm_network_interface": 4,
    "azurerm_linux_virtual_machine": 4,
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def main():
    plan = json.load(sys.stdin)
    changes = plan["resource_changes"]
    require(plan.get("applyable") and all(x["change"]["actions"] == ["create"] for x in changes),
            "Expected a create-only pilot plan")
    require(Counter(x["type"] for x in changes) == PLAN_TYPES, "Unexpected plan resource inventory")
    machines = {}
    groups = []
    for item in changes:
        after = item["change"]["after"]
        resource_type = item["type"]
        if "resource_group_name" in after:
            require(after["resource_group_name"] == GROUP, "Unexpected campaign resource group")
        if "location" in after:
            require(after["location"] == "eastus2", "Unexpected region")
        if resource_type == "azurerm_resource_group":
            groups.append(after["name"])
            require(after["tags"]["campaign"] == CAMPAIGN, "Campaign resource group tag differs")
        if resource_type == "azurerm_network_security_group":
            rules = {rule["name"]: rule for rule in after["security_rule"]}
            require(set(rules) == {"SSHToPilotOnly", "ClusterSubnet", "DenyOtherIngress"}, "Unexpected ingress rules")
            ssh = rules["SSHToPilotOnly"]
            require(ssh["direction"] == "Inbound" and ssh["access"] == "Allow" and ssh["protocol"] == "Tcp"
                    and ssh["destination_port_range"] == "22" and ssh["source_address_prefix"].endswith("/32")
                    and ssh["destination_address_prefix"] == "10.44.1.30/32", "SSH rule exceeds the pilot scope")
            require(rules["DenyOtherIngress"]["direction"] == "Inbound"
                    and rules["DenyOtherIngress"]["access"] == "Deny", "Ingress fallback must deny access")
        if resource_type == "azurerm_linux_virtual_machine":
            image, = after["source_image_reference"]
            disk, = after["os_disk"]
            require(after["tags"]["campaign"] == CAMPAIGN and after["disable_password_authentication"],
                    "Unexpected campaign tag or SSH authentication")
            require(after["disk_controller_type"] == "NVMe" and disk["disk_size_gb"] == 64
                    and disk["storage_account_type"] == "StandardSSD_LRS", "Unexpected storage configuration")
            machines[after["name"]] = {"size": after["size"], "disk_gib": 64, "image": image["version"]}
    require(groups == [GROUP], "Unexpected resource group in plan")
    require({k: v["size"] for k, v in machines.items()} == EXPECTED, "Unexpected planned VM sizes and roles")
    print(json.dumps({"region": "eastus2", "resource_group": GROUP, "create": len(changes),
                      "change": 0, "destroy": 0, "virtual_machines": machines}, indent=2))


if __name__ == "__main__":
    main()
