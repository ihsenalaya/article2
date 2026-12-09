# Azure provisioning preflight

The initial preflight found 10 Dsv7 vCPUs available. The follow-up Azure CLI query on the enabled default account verified **24 available Dsv7 vCPUs and 96 available regional vCPUs** in eastus2. The 24-vCPU quota gate now passes. No VM, disk, IP or other campaign resource was created. Campaign VM usage remains zero hours.

The archived public retail catalog gives USD 0.265 per D4s_v7-hour and USD 0.529 per D8s_v7-hour for the applicable published Linux compute meters. The four VMs would cost USD 1.588 per running hour at those rates. The planned six-hour main comparison alone would therefore cost USD 9.528 for VM compute while all four run. Account-specific rates, disks, network, registry and ancillary cost remain unverified. This is a compute scenario and does not estimate total campaign spend. See the [Azure Retail Prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices).

`python3 campaigns/r1-r2-cpu-v2-20261209/azure/preflight.py` reproduces the read-only account, quota and public retail checks and creates a new dated record. Exit 2 indicates the quota gate is closed. A successful quota check would still leave the pilot-ready infrastructure, permissions, network, full pricing and image checks to complete.


## Candidate infrastructure

The `infra/` Terraform root describes one D4s_v7 control plane, two D8s_v7 workers and one D4s_v7 pilot VM. It uses four 64 GiB Standard SSD disks. Azure Standard public IPv4 provides explicit outbound connectivity. The subnet NSG permits public SSH solely to the pilot from the configured workstation /32. Kubernetes API and listeners stay on private addresses. No fixed shutdown schedule can interrupt active measurements. The `deallocate.py` helper restricts operations to the named group, region, tag, VM names and SKUs. It checks `PowerState/deallocated` for every targeted VM.

The module passed `terraform fmt -check` and `terraform validate` with AzureRM 4.81.0. The Ubuntu Gen2 Jammy image catalog includes `22.04.202612030`. The specific image and Kubernetes/containerd runtime remain pilot decisions subject to compatibility verification. The scripts have not created any ARM resources or performed a cluster bootstrap. Keep the Terraform state and SSH configuration local.

The four 64 GiB disks each have a published E6 LRS rate of USD 4.80 per month. Each Standard static IPv4 meter is USD 0.005 per hour. This adds USD 0.020 per hour for IP addresses while allocated. Disk transactions, bandwidth and account-specific rates remain unverified. Consult the saved catalog responses for meter units and the effective date.
