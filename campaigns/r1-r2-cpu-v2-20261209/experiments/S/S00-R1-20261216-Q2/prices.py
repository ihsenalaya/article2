"""Save public East US 2 Linux pay-as-you-go retail records only."""
import datetime,urllib.parse,urllib.request,json
out={}
for sku in ['Standard_D4s_v7','Standard_D8s_v7']:
    url='https://prices.azure.com/api/retail/prices?'+urllib.parse.urlencode({'$filter':f"serviceName eq 'Virtual Machines' and armRegionName eq 'eastus2' and armSkuName eq '{sku}' and priceType eq 'Consumption'"})
    r=json.load(urllib.request.urlopen(url,timeout=12))
    rows=[row for row in r['Items'] if 'Windows' not in row['productName'] and not any(w in row['skuName'] for w in ['Low Priority','Spot']) and row['unitOfMeasure']=='1 Hour']
    print(sku,[(i['retailPrice'],i['productName']) for i in rows])
    assert len(rows)==1
    out[sku]=dict(url=url,price=rows[0],utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
with open('prices.json','x') as f:json.dump(out,f,indent=2)
