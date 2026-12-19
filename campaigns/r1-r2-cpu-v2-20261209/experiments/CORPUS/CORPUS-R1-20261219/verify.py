"""Cross-check published partitions from individual rows without loading any rule code."""
import csv
import hashlib
from pathlib import Path
from collections import Counter

ROOT=Path(__file__).resolve().parent


def read(name):
    with (ROOT/"results"/(name+".csv")).open(encoding="utf-8",newline="") as f:
        return list(csv.DictReader(f))


def check(ok,reason):
    if not ok:
        raise ValueError(reason)


def review():
    total=read("counts")
    all_units=read("units")
    files=read("sources")
    comparisons=read("comparison")
    check(len(files)==len({r["link"] for r in files})==10,"source inventory")
    check(len({(r["source"],r["key"]) for r in all_units})==len(all_units),"duplicate source key")
    check(len({r["link"] for r in all_units})==len(all_units),"duplicate source line")
    check(len(total)==5 and len(comparisons)==3,"table lengths")
    check(set(r["source"] for r in all_units)=={"KubeArmor","Tetragon","Falco"},"source coverage")
    for row in total:
        name=row["source"]
        rows=[r for r in all_units if r["source"]==name]
        if row["subset"]!="all":
            rows=[r for r in rows if r["enabled"]==str(row["subset"]=="enabled")]
        n=len(rows)
        check(n==int(row["units"]),"unit count")
        for t in ("exec","file","network"):
            check(sum(int(r[t]) for r in rows)==int(row["execution" if t=="exec" else t]),"marginal")
        classes=Counter()
        for r in rows:
            key="+".join(t for t in ("exec","file","network") if r[t]=="1")
            check(r["combination"]==key if key else r["combination"] in ("other","indeterminate"),"classification")
            classes[r["combination"]]+=1
        check(sum(v for k,v in classes.items() if "+" in k)==int(row["mixed"]),"mixed")
        check(classes["indeterminate"]==int(row["indeterminate"]) and classes["other"]==int(row["other"]),"remaining")
        hits=n-classes["other"]-classes["indeterminate"]
        check(hits==int(row["any_target"]) and row["any_percent"]==(f"{100*hits/n:.1f}" if n else ""),"union")
        if row["subset"]!="all":
            continue
        check(len({r["revision"] for r in files if r["source"]==name})==1,"one revision per source")
        reference,=[r for r in comparisons if r["source"]==name]
        check(int(reference["current_units"])==n and reference["v4_counts"]=="unavailable","V4 comparison")
        parts=[r for r in read("combinations") if r["source"]==name]
        check(len(parts)==len({r["combination"] for r in parts})==9,"partition size")
        check(sum(int(r["units"]) for r in parts)==n and
              all(classes[r["combination"]]==int(r["units"]) for r in parts),"partition")
        for key in ("exec","file"):
            dist,=[r for r in read("paths") if r["source"]==name and r["target"]==key]
            forms=[r[key+"_forms"].split("|") for r in rows if r[key]=="1"]
            check(len(forms)==int(dist["denominator"]),"path denominator")
            frequency=Counter(f for fs in forms for f in fs)
            check(sum(len(fs)>1 for fs in forms)==int(dist["multiple_forms"]),"form overlap")
            for f in ("exact","prefix","glob","other","unspecified"):
                check(frequency[f]==int(dist[f]),"form marginal")
        print(name,n,"units reconciled")
    check(all(r["enabled"] in ("False","True") for r in all_units if r["source"]=="Falco"),"activation")
    manifest={}
    for line in (ROOT/"SHA256SUMS").read_text().splitlines():
        sha,path=line.split("  ",1)
        check(path not in manifest,"duplicate checksum")
        manifest[path]=sha
    actual={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in ROOT.rglob("*") if p.is_file() and p.name!="SHA256SUMS" and "__pycache__" not in p.parts}
    check(actual==manifest,"artifact checksums")
    print(len(manifest),"checksums verified")


if __name__=="__main__":
    review()
