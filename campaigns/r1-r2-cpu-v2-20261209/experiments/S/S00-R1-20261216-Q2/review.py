"""Public offline checks. Run with python3 -B review.py on Linux, without credentials."""
import os,sys,shutil,tempfile,subprocess as sp,json,hashlib
from pathlib import Path
assert __debug__, 'do not disable assertions'
root=Path(__file__).resolve().parent
campaign=root.parents[2]
protocol=campaign/'protocol/S00-R1-20261216'
def run(*cmd,base=root):
    sp.run(cmd,cwd=base,check=True)
def main():
    run('sha256sum','-c','--quiet','SHA256SUMS',base=protocol)
    sys.path.insert(0,str(protocol))
    from reproduce import replay,verify,compare_tree
    import qualify_s
    run(sys.executable,'-B','-m','unittest','test_rules','test_lifecycle',base=protocol)
    run(sys.executable,'-B','-m','unittest','test_binding','test_collision')
    for folder in ['fixes','followup']:
        src=root/folder
        assert hashlib.sha256((src/'remote.manifest').read_bytes()).hexdigest()==(src/'image.txt').read_text().split()[0].split(':')[1]
    with tempfile.TemporaryDirectory() as tmp:
        out=Path(tmp)
        stage=out/'pilot-replay'
        stage.mkdir()
        (stage/'analysis').mkdir()
        for p in ['calibration','controls','leaf.json','images.json']:
            (stage/p).symlink_to(root/p)
        qualify_s.here=stage
        assert qualify_s.qualification()==json.loads((root/'qualified.json').read_bytes())
        for p in (stage/'analysis').iterdir():
            expected=root/'analysis'/p.name
            if p.is_file():assert p.read_bytes()==expected.read_bytes()
            else:compare_tree(p,expected)
        print('Original four-way qualification reproduced. Later SC09 hold takes precedence.',flush=True)
        replay(out)
        d=root/'records/S-063'
        run('sha256sum','--quiet','-c','SHA256SUMS','supplement.sha256',base=d)
        held=verify(d,out/d.name)
        assert held['after']==10 and held['pre_receipts']==9
        compare_tree(out/d.name,root/'analysis'/d.name)
        for script in ['report','audit','closure','event_windows']:
            run(sys.executable,'-B',script+'.py',out)
        for p in out.iterdir():
            if p.is_file():
                assert p.read_bytes()==(root/'analysis'/p.name).read_bytes(),p.name
        print('S-063 retained separately. 63 starts, 62 clean, 57 unattempted. Tables and PNG identical.')
if __name__=='__main__':main()
