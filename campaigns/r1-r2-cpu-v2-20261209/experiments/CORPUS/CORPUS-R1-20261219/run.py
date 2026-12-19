"""Reproduce the pinned descriptive corpus review. Never loads or runs any policy."""
import argparse
import csv
import hashlib
import io
import itertools
from pathlib import Path, PurePosixPath
import subprocess
import yaml

import falco
import kubearmor
import tetragon
from sources import PINS, verify

HERE = Path(__file__).resolve().parent
PROJECTS = ("KubeArmor", "Tetragon", "Falco")
CODERS = (kubearmor, tetragon, falco)
TARGETS = ("exec", "file", "network")
FORMS = ("exact", "prefix", "glob", "other", "unspecified")
COMBOS = ["+".join(xs) for k in range(1,4) for xs in itertools.combinations(TARGETS,k)]
COMBOS += ["other", "indeterminate"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(rows):
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode()


def counts(project, rows, subset="all"):
    target_sets = [set(r["targets"]) for r in rows]
    n = len(rows)
    named = [s & set(TARGETS) for s in target_sets]
    matches = lambda k: sum(k in s for s in target_sets)
    covered = sum(bool(s) for s in named)
    mixed = sum(len(s)>1 for s in named)
    require(covered + matches("other") + matches("indeterminate")==n,"unclassified")
    return dict(source=project, subset=subset, units=n, execution=matches("exec"),
                file=matches("file"), network=matches("network"), mixed=mixed,
                other=matches("other"), indeterminate=matches("indeterminate"),
                any_target=covered, any_percent=f"{100*covered/n:.1f}" if n else "")


def combination(row):
    members = set(row["targets"])
    key = "+".join(k for k in (*TARGETS,"other","indeterminate") if k in members)
    require(key in COMBOS and len(key.split("+"))==len(row["targets"]), "invalid combination")
    return key


def path_counts(project, rows, event):
    group = [r for r in rows if event in r["targets"]]
    values = [r[event+"_forms"] for r in group]
    for r in rows:
        fs = r[event+"_forms"]
        require(bool(fs)==(event in r["targets"]) and set(fs)<=set(FORMS) and len(fs)==len(set(fs))
                and ("unspecified" not in fs or len(fs)==1), "path inventory")
    return dict(source=project, target=event, denominator=len(group),
                **{f:sum(f in v for v in values) for f in FORMS},
                multiple_forms=sum(len(v)>1 for v in values))


def run(root):
    repos=[(root/p.split("/")[1]/".git").exists() for p,_,_,_ in PINS]
    require(all(repos) or not any(repos),"mixed source types")
    def read(project,rev,path):
        folder=root/project.split("/")[1]
        if all(repos):
            return subprocess.check_output(["git","--no-lazy-fetch","cat-file","blob",rev+":"+path],cwd=folder)
        return (folder/path).read_bytes()

    checked=[]
    if all(repos):
        checked=list(verify(root))
    else:
        for project,rev,entry,digest in PINS:
            payload=read(project,rev,entry)
            require(hashlib.sha256(payload).hexdigest()==digest,"source bytes")
            checked.append([project,rev,entry,len(payload),digest])
    with (HERE/"candidate_inputs.csv").open(newline="", encoding="utf-8-sig") as stream:
        require(list(csv.reader(stream))[1:] == [list(map(str,r)) for r in checked], "input manifest")
    files, units, totals, combos, paths, excluded, comparisons = [], [], [], [], [], [], []
    for project,coder,(repo,rev,entry,_) in zip(PROJECTS,CODERS,PINS,strict=True):
        cache = {}
        def read_blob(path):
            path_obj=PurePosixPath(path)
            require(not path_obj.is_absolute() and ".." not in path_obj.parts and path_obj.as_posix()==path,
                    "invalid path")
            if path not in cache:
                data=read(repo,rev,path)
                files.append(dict(source=project, repository=repo, revision=rev, path=path,
                                  size=len(data), sha256=hashlib.sha256(data).hexdigest(),
                                  link=f"https://github.com/{repo}/blob/{rev}/{path}"))
                cache[path]=data
            return cache[path]
        data=read_blob(entry)
        rows=coder.classify(data,read_blob)
        require(len(rows)==len({r["key"] for r in rows})==len({r["line"] for r in rows}),
                "duplicate identity or source position")
        require(len(cache)=={"KubeArmor":2, "Tetragon":7, "Falco":1}[project], "support file inventory")
        for r in rows:
            require(1<=r["line"]<=len(data.splitlines()) and r["reason"],"source locator")
            units.append(dict(source=project, key=r["key"], line=r["line"], enabled=r.get("enabled",""),
                              combination=combination(r),
                              **{t:int(t in r["targets"]) for t in TARGETS},
                              exec_forms="|".join(r["exec_forms"]),file_forms="|".join(r["file_forms"]),
                              reason=r["reason"],link=f"https://github.com/{repo}/blob/{rev}/{entry}#L{r['line']}"))
        totals.append(counts(project, rows))
        comparisons.append(dict(source=project, current_units=len(rows), v4_units="unavailable",
                                v4_counts="unavailable", numeric_difference="not computable",
                                reason="Original archive and original deduplication rules unavailable"))
        parts = [dict(source=project, combination=key, units=sum(combination(r)==key for r in rows))
                 for key in COMBOS]
        require(sum(p["units"] for p in parts)==len(rows),"partition")
        combos.extend(parts)
        paths.extend(path_counts(project, rows, e) for e in ("exec","file"))
        def exclude(kind, number, reason):
            excluded.append(dict(source=project, item=kind, count=number, reason=reason))
        exclude("omitted named units",0,"All registered units retained")
        if project=="Falco":
            decls=yaml.safe_load(data)
            for key in ("macro","list","required_engine_version","required_plugin_versions"):
                exclude(key,sum(key in r for r in decls),"Supporting declaration outside the rule denominator")
            enabled=[r for r in rows if r["enabled"]]
            totals.append(counts(project,enabled,"enabled"))
            totals.append(counts(project,[r for r in rows if not r["enabled"]],"disabled"))
        elif project=="Tetragon":
            exclude("index references",len(coder.INDEX_REF.findall(data.decode())),
                    "Joined to the anchored use cases, no duplicate units")
        else:
            original=yaml.safe_load(data)["policyRules"]
            exclude("applicability preconditions",sum("precondition" in r for r in original),
                    "Entry applicability, not operational targets")
    return {name+".csv":encode(rows) for name,rows in [
        ("sources",files),("units",units),("counts",totals),("combinations",combos),
        ("paths",paths),("exclusions",excluded),("comparison",comparisons)]}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("snapshots",type=Path)
    cli.add_argument("--out",type=Path,help="new output directory, otherwise compare against results")
    opt=cli.parse_args()
    outputs=run(opt.snapshots.resolve())
    if opt.out:
        opt.out.mkdir(exist_ok=False)
        for k,b in outputs.items():
            (opt.out/k).write_bytes(b)
    else:
        saved=HERE/"results"
        require(set(p.name for p in saved.iterdir())==set(outputs),"file inventory")
        for k,b in outputs.items():
            require((saved/k).read_bytes()==b,"mismatch "+k)
        print("All seven CSV files reproduced byte for byte")
    print(outputs["counts.csv"].decode(),end="")
