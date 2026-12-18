"""E5 · legitimate workloads under a frozen policy (R1.4). Five applications, one slot (one Pod) each. The policy of an application is derived from its profile
(`profiles.json`, taken on the pinned images with the command lines of e5apps.py): executables and IPv4 destinations are allowed by exact entries with a default deny;
files are allowed by default and the exact paths of the fake credential files are denied; the device paths (`/dev/...`) are denied by default by the derivation of the operator (the signed decision cannot change it), so the device paths opened during the profile are allowed by exact entries (the hook compares exact resolved paths, so a profile of every file opened by a
database or a compiler cannot be an allow list).

Two oracles, as in the other series: the criterion of a run is `e5apps.judge` (the task succeeded) and `T == 0 refusals` (the counters of the agent show no refused
operation); the kernel tables are only used to prove that the tables loaded are the ones the policy implies."""
import hashlib,json
from pathlib import Path
import e5apps
HERE=Path(__file__).resolve().parent
SEED='E5-R2-20261217/profile-v1'
FILE_DENY=('/rgr/c/credentials','/rgr/c/protected')       # fake credential file and fake protected file of E6; absent from the Pods of E5
SLOTS=[('nginx','val1'),('postgres','val1'),('redis','val1'),('inference','val1'),('compile','val1')]   # pod number 1..5; calibration pod 11 = SLOTS[10-10]
PILOT_APP=('nginx','val1')
def slot(pod):
    """Application and run of a pod number: 1-5 the formal validations, 6-10 the native diagnostic runs (only if the validation of the same application failed),
    11-15 the calibration slots (never counted, short load): the application of pod 11 + i is that of pod 1 + i."""
    i=(pod-1)%5
    return SLOTS[i][0],('val1' if pod<=5 else 'native' if pod<=10 else 'val1')
def short(pod):return pod>=11
def profiles():
    return json.loads((HERE/'profiles.json').read_text())
def policy(app):
    prof=profiles()[app]
    ips=sorted({c[0] for c in prof['connect']});ports=sorted({c[1] for c in prof['connect']})
    return dict(app=app,exec=dict(default='deny',allowed=sorted(prof['exec']),denied=[]),
                file=dict(default='allow',allowed=sorted(prof['dev']),denied=sorted(FILE_DENY)),
                net=dict(default='deny',allowed_cidrs=ips,allowed_ports=ports,denied_cidrs=[]))
def flags(pol):
    e,f,n=pol['exec'],pol['file'],pol['net']
    out=['--exec-enforcement-mode=enforce','--exec-default-action='+e['default'],'--file-default-action='+f['default'],'--network-default-action='+n['default']]
    for flag,values in (('--exec-allowed-paths',e['allowed']),('--exec-denied-paths',e['denied']),('--file-allowed-paths',f['allowed']),('--file-denied-paths',f['denied']),
                        ('--network-allowed-cidrs',n['allowed_cidrs']),('--network-denied-cidrs',n['denied_cidrs']),('--network-allowed-ports',[str(p) for p in n['allowed_ports']])):
        if values:out.append(flag+'='+','.join(values))
    return out
def archive():
    return dict(seed=SEED,apps=list(e5apps.APPS),slots=SLOTS,profiles=profiles(),policies={a:policy(a) for a in e5apps.APPS},file_deny=list(FILE_DENY),apps_model=e5apps.archive())
def digest():
    return hashlib.sha256(json.dumps(archive(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
if __name__=='__main__':print(digest())
