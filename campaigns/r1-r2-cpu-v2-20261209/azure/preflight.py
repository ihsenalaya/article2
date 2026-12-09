#!/usr/bin/env python3
"""Read-only Azure gate. Does not request quota or create any resource."""
import datetime
import json
from pathlib import Path
import subprocess
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
OUT = HERE/datetime.datetime.now(datetime.timezone.utc).strftime("preflight-%Y%m%dT%H%M%SZ")
OUT.mkdir()


def az(name, args):
    command = ["az", *args, "-o", "json"]
    start = datetime.datetime.now(datetime.timezone.utc).isoformat()
    r = subprocess.run(command, capture_output=True, text=True, timeout=600)
    (OUT/(name+".json")).write_text(json.dumps(dict(command=command, started_at=start,
        finished_at=datetime.datetime.now(datetime.timezone.utc).isoformat(), exit_code=r.returncode,
        stdout=r.stdout, stderr=r.stderr), indent=2)+"\n")
    r.check_returncode()
    return json.loads(r.stdout)


def retail(filter_text):
    url = "https://prices.azure.com/api/retail/prices?"+urllib.parse.urlencode({"$filter":filter_text, "currencyCode":"USD"})
    items, pages = [], []
    while url:
        with urllib.request.urlopen(url, timeout=60) as response:
            data = json.load(response)
        pages.append(dict(url=url, response=data))
        items.extend(data["Items"])
        url = data.get("NextPageLink")
    return items, pages


def main():
    # Account IDs are used only in memory. Public evidence identifies the
    # selected default account by name and state, without user credentials.
    account = az("account", ["account", "show", "--query", "{name:name,isDefault:isDefault,state:state}"])
    if not account["isDefault"] or account["state"] != "Enabled":
        raise RuntimeError("no enabled default account; no automatic account switch")
    quota = az("quota", ["vm", "list-usage", "--location", "eastus2", "--query",
        "[?name.value=='StandardDsv7Family' || name.value=='cores'].{name:name.value,currentValue:currentValue,limit:limit}"])
    gate = dict(region="eastus2", required_vcpus=24, required_memory_gib=96,
                required_skus={"Standard_D4s_v7":2, "Standard_D8s_v7":2},
                resources_created=False, quota_sufficient=False, status="blocked")
    available = {r["name"]:int(r["limit"])-int(r["currentValue"]) for r in quota}
    gate["available_vcpus"] = available
    gate["quota_sufficient"] = all(available.get(k, -1) >= 24 for k in ("cores", "StandardDsv7Family"))
    if not gate["quota_sufficient"]:
        gate["reason"] = "Required 24 Dsv7 vCPUs exceed available family quota; no topology or region substitution, no automatic quota increase."
    else:
        gate["status"] = "quota_passed"
        gate["reason"] = "The quota passes. Provisioning depends on the local, price, permission, image and pilot readiness checks."
    (OUT/"gate.json").write_text(json.dumps(gate, indent=2)+"\n")
    print(json.dumps(gate, indent=2), flush=True)
    filter_text = "armRegionName eq 'eastus2' and (armSkuName eq 'Standard_D4s_v7' or armSkuName eq 'Standard_D8s_v7') and priceType eq 'Consumption'"
    items, pages = retail(filter_text)
    (OUT/"retail-prices-raw.json").write_text(json.dumps(pages, indent=2)+"\n")
    rates = {}
    for sku in gate["required_skus"]:
        found = [i for i in items if i["armSkuName"] == sku and i["type"] == "Consumption"
                 and i["unitOfMeasure"] == "1 Hour" and i["isPrimaryMeterRegion"]
                 and not any(word in (i["productName"]+" "+i["skuName"]).lower() for word in ("windows", "spot", "low priority"))]
        if len(found) != 1:
            rates[sku] = dict(status="ambiguous or unavailable", matched_rows=len(found))
        else:
            rates[sku] = dict(status="public retail rate only", usd_per_hour=found[0]["retailPrice"], meter_id=found[0]["meterId"])
    compute = sum(gate["required_skus"][s]*rates[s]["usd_per_hour"] for s in rates) if all("usd_per_hour" in rates[s] for s in rates) else None
    ancillary = {}
    ancillary_pages = []
    for label, meter, unit in (("disk_64_gib", "E6 LRS Disk", "1/Month"),
                               ("public_ipv4", "Standard IPv4 Static Public IP", "1 Hour")):
        found, responses = retail(f"armRegionName eq 'eastus2' and meterName eq '{meter}' and priceType eq 'Consumption'")
        ancillary_pages.extend(responses)
        matching = [i for i in found if i["unitOfMeasure"] == unit]
        primary = [i for i in matching if i["isPrimaryMeterRegion"]]
        if primary:
            matching = primary
        ancillary[label] = dict(count=4, unit=unit,
            usd_per_unit=matching[0]["retailPrice"] if len(matching) == 1 else None,
            meter_id=matching[0]["meterId"] if len(matching) == 1 else None)
    (OUT/"ancillary-prices-raw.json").write_text(json.dumps(ancillary_pages, indent=2)+"\n")
    (OUT/"cost-scope.json").write_text(json.dumps(dict(rates=rates, compute_usd_per_hour=compute,
        principal_comparison_minimum_vm_hours=24, principal_comparison_compute_usd=None if compute is None else compute*6,
        meaning="Six hours wall time for the main 30x3x240s comparison alone, on all four VMs; not a total campaign estimate.",
        account_discounts="not retrieved; no claim that public retail is the account's contracted rate",
        ancillary_public_rates=ancillary,
        remaining_costs="actual storage transactions, outbound traffic, account-specific prices and registry use are unverified",
        actual_campaign_compute_usage_hours=0, actual_billing="not queried; no campaign resources created"), indent=2)+"\n")
    raise SystemExit(0 if gate["quota_sufficient"] else 2)


if __name__ == "__main__":
    main()
