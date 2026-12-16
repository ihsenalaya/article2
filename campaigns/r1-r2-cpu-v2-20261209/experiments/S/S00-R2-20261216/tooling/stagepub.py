from pathlib import Path
import os,subprocess,re,sys
x=Path(os.environ['X'])
os.chdir(x)
files=[]
for item in sys.argv[1:]:
    root=Path(item)
    assert not root.is_absolute() and '..' not in root.parts and root.exists()
    for f in ([root] if root.is_file() else root.rglob('*')):
        if f.is_dir():continue
        assert f.is_file() and not f.is_symlink() and f.suffix not in ['.key','.pem','.pyc','.gcm']
        if re.search(rb'(PRIVATE KEY|privateKeyHex|BEGIN OPENSSH|Bearer [a-zA-Z0-9._=-]+|gh[pousr]_[A-Za-z0-9]{20,}|/home/|/mnt/|client-key-data|kubeconfig:|ai.sovereign.io/placement-token)',f.read_bytes(),re.I) and f.suffix!='.py':raise ValueError(f)
        files.append(str(f))
subprocess.run(['git','add','--',*files],check=True)
