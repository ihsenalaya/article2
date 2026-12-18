"""Reconstruct the public H0 A7 subset without importing a private controller."""
from pathlib import Path
import sys
import hashlib
import ast
HERE=Path(__file__).resolve().parent
A6=HERE.parent/'H100-launch-20261218-A6'
sys.path.insert(0,str(A6))
from assemble import prepare,copy
from guard6 import need

def migrate(out):
    for file in sorted(out.iterdir()):
        if not file.is_file() or file.suffix not in (".py",".sh",".txt"):continue
        text=file.read_text().replace("/act6","/act7").replace("rg-a6-","rg-a7-")
        text=text.replace("handler6.py","handler7.py").replace("entry_state6.py","entry_state7.py")
        if file.suffix==".py":ast.parse(text)
        if file.name in ("handler6.py","entry_state6.py"):
            file=file.rename(file.with_name(file.name.replace('6.py','7.py')))
        file.write_bytes(text.encode())
    for module in ("integrated.py","linux_sequence.py"):
        copy(out/module,(A6/module).read_bytes())
    verify(out)

def verify(out):
    for file in out.iterdir():
        if file.is_file() and file.suffix in (".py",".sh",".txt"):
            need(all(token not in file.read_text() for token in
                 ("/act6","rg-a6-","handler6.py","entry_state6.py")),"stale path in "+file.name)
    for name in ("session.sh","prepare_env.sh","handler7.py","entry_state7.py","sample.py","hostcheck.py"):
        need("/act7" in (out/name).read_text(),"missing path "+name)
    shell=(out/"session.sh").read_text()
    need("for f in handler7.py entry_state7.py" in shell and "rg-a7-restore" in shell and
         "rg-a7-restore" in (out/"manage.py").read_text(),"inconsistent recovery")
    return {f.relative_to(out).as_posix():hashlib.sha256(f.read_bytes()).hexdigest()
            for f in out.rglob("*") if f.is_file()}

def build(out):
    prepare(out)
    migrate(out)
    return verify(out)

if __name__=="__main__":
    print(len(build(Path(sys.argv[1]))),"public inputs rebuilt")
