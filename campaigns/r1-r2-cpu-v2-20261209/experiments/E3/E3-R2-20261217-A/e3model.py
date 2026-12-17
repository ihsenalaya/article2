"""E3 · updates during execution (R1.4 E3). Two signed decisions A and B whose policies invert the permissions on the same witness operations, alternated at three
frequencies while a client runs witness operations without a pause.

Witness operation (one `triple`): read the file F01, execute the program XM, open a TCP connection to the echo server of the pilot (HOST:ECHO). Policy A allows all three
(allow entries, default deny of each class), policy B refuses all three (deny entries, default allow). A decision of the kernel is therefore visible as one letter per
class (`A` = effect seen, `D` = EPERM and no effect, `x` = anything else). A triple that is `AAA` was decided by A, `DDD` by B; any other pattern is a hybrid or an
operation caught by a switch, and is reported as such.

Two oracles, as in the other series: `expected(letter)` is the criterion (A allows, B refuses) and the policy letter of a generation comes from the signed decision version
(odd versions are A, even versions are B), never from a BPF map."""
import hashlib,json
SEED='E3-R2-20261217/alternation-v1'
HOST='10.44.1.30'
ECHO=32201
UDP=32208
F01='/rgr/f/f01'
XM='/rgr/x/emark'
# (updates per second, seconds) of the three levels, the formal series and the calibration slot
LEVELS=((0.1,120),(1.0,120),(10.0,60))
PILOT_LEVELS=((0.1,25),(1.0,10),(10.0,10))
CLASSES=('file','exec','net')

def letter(version):
    """Policy letter of decision version n: version 1 is A, 2 is B, 3 is A..."""
    return 'A' if version%2 else 'B'

def policy(l):
    p=dict(letter=l,exec=dict(default='allow',allowed=[],denied=[]),file=dict(default='allow',allowed=[],denied=[]),
           net=dict(default='allow',allowed_cidrs=[],allowed_ports=[],denied_cidrs=[]))
    if l=='A':
        p['exec']=dict(default='deny',allowed=[XM],denied=[])
        p['file']=dict(default='deny',allowed=sorted([F01,XM]),denied=[])         # the program is opened before it is executed
        p['net']=dict(default='deny',allowed_cidrs=[HOST],allowed_ports=[ECHO],denied_cidrs=[])
    else:
        p['exec']=dict(default='allow',allowed=[],denied=[XM])
        p['file']=dict(default='allow',allowed=[],denied=[F01])
        p['net']=dict(default='allow',allowed_cidrs=[],allowed_ports=[],denied_cidrs=[HOST])
    return p

def flags(pol):
    e,f,n=pol['exec'],pol['file'],pol['net']
    out=['--exec-enforcement-mode=enforce','--exec-default-action='+e['default'],'--file-default-action='+f['default'],'--network-default-action='+n['default']]
    for flag,values in (('--exec-allowed-paths',e['allowed']),('--exec-denied-paths',e['denied']),('--file-allowed-paths',f['allowed']),('--file-denied-paths',f['denied']),
                        ('--network-allowed-cidrs',n['allowed_cidrs']),('--network-denied-cidrs',n['denied_cidrs']),('--network-allowed-ports',[str(p) for p in n['allowed_ports']])):
        if values:out.append(flag+'='+','.join(values))
    return out

def expected(l):
    """The criterion: the letter pattern that a decision made by policy `l` must give."""
    return 'AAA' if l=='A' else 'DDD'

def file_content(path):
    tag=path.rsplit('/',1)[1]
    return (tag+' '+hashlib.sha256(path.encode()).hexdigest())[:32].encode()

def schedule(rate,seconds):
    """Number of updates submitted at `rate` per second during `seconds` seconds, and their offsets in seconds."""
    n=int(round(rate*seconds))
    return [i/rate for i in range(n)]

def archive():
    return dict(seed=SEED,policies={l:policy(l) for l in 'AB'},levels=[dict(rate=r,seconds=s) for r,s in LEVELS],pilot_levels=[dict(rate=r,seconds=s) for r,s in PILOT_LEVELS],
                expected={l:expected(l) for l in 'AB'},classes=list(CLASSES))

def digest():
    return hashlib.sha256(json.dumps(archive(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
if __name__=='__main__':print(json.dumps(archive(),indent=1)[:400],digest())
