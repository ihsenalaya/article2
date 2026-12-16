"""Offline successor design. The parent owns cleanup even on nonzero child exit."""
from contextlib import contextmanager
import fcntl,subprocess
@contextmanager
def owner(lock):
    with lock.open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

def run(lock,active,steps,release,confirm):
    with owner(lock):
        if active():
            raise RuntimeError('existing lease')
        try:
            for step in steps:
                step()
        finally:
            # First step is reservation. Never release resources outside our own lease.
            if active():
                try:release()
                finally:confirm()

def child(argv,timeout):
    return lambda:subprocess.run(argv,check=True,timeout=timeout)
