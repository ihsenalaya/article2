"""Selective lab connection telemetry for a staged copy of the E10 agent.
No network access or changes to BPF hooks, authorization, or signed evidence.
"""
from pathlib import Path
import ipaddress,hashlib
MAIN='2df1389dc0ff3e4f8b4dfac2e81c9f9e3afe6ce27c425bf539f75b25f9a3fa7a'
BPF='92563eeae21846711465685418680f362e90de990c09f95e4655c6a05fc5498f'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(x,msg):
 if not x:raise ValueError(msg)
def profile(address,port):
 ip=ipaddress.IPv4Address(address)
 need(str(ip)==address and any(ip in ipaddress.IPv4Network(n)for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),'private witness only')
 need(type(port) is int and 1024<=port<=65535,'lab port')
 return int.from_bytes(ip.packed,'little')
def render(address,port):
 word=profile(address,port)
 return '''package main

import (
 "fmt"
 "github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
)

// AgentEvent contains s_addr in network byte order on Linux amd64.
// Keep the original timestamp and both IDs. Never infer a return value here.
func e10ConnectionLine(e bpfobjs.AgentEvent) string {
 if e.Type!=3 || e.DestAddrV4!=@WORD@ || e.DestPort!=@PORT@ {return ""}
 d:=e.DestAddrV4
 return fmt.Sprintf("E10_CONNECT_V1 %d %d %d %d %d %d %d.%d.%d.%d %d",
   e.TimestampNs,e.CgroupId,e.Tgid,e.Pid,e.HookMode,e.Decision,
   byte(d),byte(d>>8),byte(d>>16),byte(d>>24),e.DestPort)
}
'''.replace('@WORD@',str(word)).replace('@PORT@',str(port))
def stage(module,address,port):
 body=render(address,port)
 target=module/'cmd/agent'
 main=target/'main.go'
 obj=module/'internal/bpfobjs/agent_x86_bpfel.o'
 need(sha(main)==MAIN and sha(obj)==BPF,'unreviewed agent or embedded object')
 need((module.parent/'E10-OFFLINE-DRAFT').is_file()and not (module.parent/'build.json').exists(),'use an isolated draft')
 need(not main.is_symlink()and main.stat().st_nlink==1,'source alias')
 key='func (a *accumulator) handle(e bpfobjs.AgentEvent) {\n'
 raw=main.read_text()
 need(raw.count(key)==1,'accumulator drift')
 added='\tif line := e10ConnectionLine(e); line != "" {\n\t\tfmt.Println(line)\n\t}\n'
 with (target/'e10_connection.go').open('x')as f:f.write(body)
 main.write_text(raw.replace(key,key+added))
 need(main.read_text().replace(added,'')==raw,'unintended change')
