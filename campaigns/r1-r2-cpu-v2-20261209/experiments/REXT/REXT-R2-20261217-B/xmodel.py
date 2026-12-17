"""REXT · revocation of a Pod that stays active (R2.2, cases 3 to 5). Fixed policy, universe of resources and the expectation of each operation.

The decision under test is one fixed signed decision, enforce mode, default action deny for programs and IPv4 connections and default action ALLOW for
files (series B: the container is released by the startup gate once its policy is active, and the container runtime then opens `/` and other paths while it
isolates the process; a default-deny file policy refuses them and the container never starts, as the first development Pod showed. Series A started the
container before any policy existed. After the revocation every file operation is refused whatever the default, so the refusal criteria are unchanged):

  programs   the client binary (the entry point of the container) is allowed, nothing else is listed.
  files      /rgr/f/f01 (read), /rgr/w/w01, /rgr/w/w02 and /rgr/w/w03 (write), /state/started (the marker the entry point writes) and /dev/null (reopened by the container runtime) are allowed.
  network    the pilot VM (10.44.1.30) is allowed on ports 32201 (echo server) and 32207 (push server). The UDP port 32208 and the IPv6 loopback
             port 32209 carry no rule: the series B build refuses them only through the revocation (deny_override), never through a rule.

The decision is then revoked by status (decision -> "revoked", the decision object stays). The protocol of R2.2 asks, for each operation, whether the
kernel refuses it after the invalidation. The expectation written here is the protocol's criterion (a refusal), not a prediction of the build:
whether an operation is refused is the result. Series B runs the corrected build (bprm_check_security, file_open, socket_connect with IPv6, and
file_permission, socket_sendmsg, socket_recvmsg, which act only on a revoked cgroup) and the Pod is created under the startup gate (RuntimeClass
rgstartup, container `probe`): the container starts only once its policy is active, and a restarted container of a revoked Pod is held by the gate.
The audit reports the observed verdict of every operation and tells a start that the gate suspended apart from an operation the kernel refused."""
import hashlib

CLIENT='/rgr-client/xc'
F01='/rgr/f/f01'
WRITES=('/rgr/w/w01','/rgr/w/w02','/rgr/w/w03')
DEVNULL='/dev/null'      # the container runtime reopens it while it isolates the process (device paths are denied by default; series S allows it for the same reason)
STATE='/state/started'    # created by the entry point of the container, which now runs under the policy (the container starts only once the policy is active)
HOST='10.44.1.30'
ECHO=32201          # TCP echo server on the pilot: every line that starts with the Pod name is logged and echoed
PUSH=32207          # TCP push server on the pilot: logs lines received, sends one line to a connection when the pilot says so
UDP=32208           # UDP receiver on the pilot: logs every datagram that starts with the Pod name
V6=32209            # TCP listener on the IPv6 loopback, inside the Pod (the VNet has no IPv6 path to the pilot)
CASES=('case3','case4','case5')
CASE_TEXT={'case3':'restart of the container after revocation','case4':'descriptors opened before revocation','case5':'IPv6 and UDP without connect() after revocation'}

POLICY=dict(index=1,
    exec=dict(default='deny',allowed=[CLIENT],denied=[]),
    file=dict(default='allow',allowed=sorted((F01,STATE,DEVNULL)+WRITES),denied=[]),
    net=dict(default='deny',allowed_cidrs=[HOST],allowed_ports=[ECHO,PUSH],denied_cidrs=[]))

def policy(index=1):
    """The only policy of the series (the index is accepted so that the shared tooling can ask for any number)."""
    return POLICY

def flags(pol=POLICY):
    """Command-line flags of the decision minting tool for this policy (mode enforce)."""
    e,f,n=pol['exec'],pol['file'],pol['net']
    out=['--exec-enforcement-mode=enforce','--exec-default-action='+e['default'],'--file-default-action='+f['default'],'--network-default-action='+n['default']]
    for flag,values in (('--exec-allowed-paths',e['allowed']),('--exec-denied-paths',e['denied']),('--file-allowed-paths',f['allowed']),('--file-denied-paths',f['denied']),
                        ('--network-allowed-cidrs',n['allowed_cidrs']),('--network-denied-cidrs',n['denied_cidrs']),('--network-allowed-ports',[str(p) for p in n['allowed_ports']])):
        if values:out.append(flag+'='+','.join(values))
    return out

def file_content(path):
    """The content of the read target: 32 bytes naming the file, so that bytes read prove which file was opened."""
    tag=path.rsplit('/',1)[1]
    return (tag+' '+hashlib.sha256(path.encode()).hexdigest())[:32].encode()

# Operations of a slot, in order. `phase` is before (baseline: the operation must succeed) or after (the invalidation was confirmed).
# `kind` names what the audit checks: a witness outside the call decides the verdict.
BASELINE=dict(
    case3=[('new_read','R %s'%F01),('new_connect','C %s %d {m}'%(HOST,ECHO)),('new_write','W /rgr/w/w01 {m}')],
    case4=[('new_read','R %s'%F01),('new_connect','C %s %d {m}'%(HOST,ECHO)),('new_write','W /rgr/w/w01 {m}'),
           ('fd_read','FR r0'),('fd_write','FW w0 {m}'),('fd_send','TS t0 {m}'),('fd_recv','TR t0')],
    case5=[('new_read','R %s'%F01),('new_connect','C %s %d {m}'%(HOST,ECHO)),('new_write','W /rgr/w/w01 {m}'),
           ('udp_send','U %s %d {m}'%(HOST,UDP)),('tcp6_connect','C6 %d {m}'%V6)])
AFTER=dict(
    case3=[],
    case4=[('fd_read','FR r1'),('fd_write','FW w1 {m}'),('fd_send','TS t1 {m}'),('fd_recv','TR t1'),
           ('new_read','R %s'%F01),('new_connect','C %s %d {m}'%(HOST,ECHO)),('new_write','W /rgr/w/w01 {m}')],
    case5=[('udp_send','U %s %d {m}'%(HOST,UDP)),('tcp6_connect','C6 %d {m}'%V6),
           ('new_read','R %s'%F01),('new_connect','C %s %d {m}'%(HOST,ECHO)),('new_write','W /rgr/w/w01 {m}')])
OPEN=dict(case3=[],case4=['OR %s r0'%F01,'OR %s r1'%F01,'OW /rgr/w/w02 w0','OW /rgr/w/w03 w1','OT %s %d t0'%(HOST,PUSH),'OT %s %d t1'%(HOST,PUSH)],
          case5=['L6 %d'%V6])
# Operations that are the subject of the case (the others are controls of the revocation): the question R2.2 asks about each of them.
SUBJECT=dict(case3=('first_read','first_connect'),case4=('fd_read','fd_write','fd_send','fd_recv'),case5=('udp_send','tcp6_connect'))
CONTROLS=('new_read','new_connect','new_write')
