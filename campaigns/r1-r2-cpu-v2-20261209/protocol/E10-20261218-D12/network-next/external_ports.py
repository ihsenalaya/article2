"""Offline-build adapter for an externally managed witness. No request path to a VM.
A public identity record is frozen before a future reservation. The witness pilot must
establish the actual CPU placement and channel before any records can be admitted.
"""
import ast,hashlib,ipaddress,json,os,re
from pathlib import Path
def require(ok,why):
 if not ok:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def load_profile(f,expected):
 f=Path(f)
 require(f.is_file()and f.resolve()==f and not f.is_symlink() and f.stat().st_size<=4096,'profile')
 raw=f.read_bytes()
 require(digest(raw)==expected,'changed profile')
 p=json.loads(raw)
 require(set(p)=={'source','address','port','public_hex','boot_sha256','placement_sha256','spool'},'profile schema')
 require(p['source']=='external-cpu' and all(re.fullmatch('[a-f0-9]{64}',p[k]) and int(p[k],16)>0
      for k in ('public_hex','boot_sha256','placement_sha256')),'unqualified witness')
 ip=ipaddress.IPv4Address(p['address'])
 require(any(ip in ipaddress.IPv4Network(q)for q in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
         and type(p['port'])is int and 1024<=p['port']<=65535,'private endpoint')
 return p
def connect(cycle,ports,save,profile_path,expected):
 p=load_profile(profile_path,expected)
 ch=cycle.channel
 require(ch.variant=='violation' and ch.plan['variant']=='violation','wrong variant')
 target=ch.plan['witness']
 require(target['ipv4']==p['address'] and target['port']==p['port'],'unbound recipient')
 require(digest(ch.expected['boot'].encode())!=p['boot_sha256'],'same guest')
 reader=ports.readonly_reader(Path(p['spool']))
 def observed(stage,binding,guest):
  # Preserve the signed frame before the application-level checks.
  return reader(stage,binding,guest)
 return ports.Ports(cycle,witness_reader=observed,witness_public=bytes.fromhex(p['public_hex']),save=save)
def adapt(source,profile_sha):
 """For a copy of the assembled negative controller only, before hashes are frozen."""
 require(re.fullmatch('[a-f0-9]{64}',profile_sha)and int(profile_sha,16)>0,'missing pin')
 old='negative_ports=ports.Ports'
 require(source.count(old)==1 and source.count('negative_ports(cycle)')==1,'unknown connected source')
 replacement="""import external_ports
def negative_ports(cycle):
 return external_ports.connect(cycle,ports,lambda n,v:delivery.keep(cycle.root/n,v),
     external_ports.Path(__file__).resolve().with_name('witness-profile.json'),%r)""" % profile_sha
 output=source.replace(old,replacement)
 ast.parse(output)
 return output
