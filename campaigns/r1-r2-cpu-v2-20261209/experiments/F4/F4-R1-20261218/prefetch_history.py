"""Fetch the two pinned F4 reference objects into a fresh Git clone."""
import subprocess
import hashlib
import f4_history as h

def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', *args], cwd=h.HERE)

def main():
    if git('remote', 'get-url', 'origin').decode().strip() != 'https://github.com/ihsenalaya/article2.git':
        raise ValueError('expected official HTTPS origin')
    git('fetch', '-q', '--no-tags', '--depth=1', '--filter=blob:none', 'origin', h.TAG+':'+h.TAG)
    if git('rev-parse', h.TAG+'^{commit}').decode().strip() != h.COMMIT:
        raise ValueError('unexpected submission')
    for name, blob in h.SOURCES.values():
        data=git('cat-file','blob',h.COMMIT+':'+h.RAW+'/'+name)
        if hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()!=blob:
            raise ValueError('unexpected reference data')
    print('Both historical F4 archives fetched and verified')

if __name__=='__main__':
    main()
