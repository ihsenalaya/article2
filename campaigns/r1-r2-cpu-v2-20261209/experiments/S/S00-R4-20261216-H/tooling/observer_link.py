"""Readiness handshake for the audit observer.

The observer follows two live streams, the agent log on the pilot and the API
audit log on the control plane. Each stream is started through a fresh SSH
connection, and that connection can take more than two seconds when no
multiplexed master is left. An event written before the remote command is
running is never seen. Each remote command therefore prints READY once it is
running and positioned at the end of its source, and the observer does not
return from open() until both streams have said so.
"""
import threading
READY=b'RG-OBSERVER-READY'
WAIT=30
def plans_command(kubectl):
    """Print READY, then follow the agent log. The log call itself asks for the last four seconds."""
    return 'echo '+READY.decode()+'; '+kubectl
def api_command(hostdir,prefix='sudo -n '):
    """Follow the API audit log from its end and print READY after the follower has had time to position itself."""
    return (prefix+"sh -c 'timeout 150 tail -s 0.005 -n 0 -f "+hostdir+"/events/api.log & t=$!; sleep 0.3; echo "
            +READY.decode()+"; wait $t'")
class Gate:
    def __init__(self,kinds):
        self.events={k:threading.Event() for k in kinds}
    def feed(self,kind,raw):
        """True when the line was the READY marker, which is then not an observation."""
        if raw.strip()!=READY:return False
        self.events[kind].set()
        return True
    def wait(self,timeout=WAIT):
        for kind,e in self.events.items():
            if not e.wait(timeout):raise TimeoutError(kind+' observer is not running')
