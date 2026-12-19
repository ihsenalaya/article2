"""Descriptive coding of named KubeArmor policyRules at the registered revision."""
import hashlib
import yaml

ENTRY_SHA256 = "562301e14ddc63eee368edf4d17fa3fa84c8609cd3843931c5e9371352ab3d8a"
LINK_SHA256 = "c6d3eeaed8950d95c353fe3260a9d9bf5aba16ece39df666011457860eeab008"


def classify(data, read_blob):
    if hashlib.sha256(data).hexdigest() != ENTRY_SHA256:
        raise ValueError("KubeArmor entry file differs from the pin")
    entries = yaml.safe_load(data)["policyRules"]
    sections = yaml.compose(data, Loader=yaml.SafeLoader).value
    nodes, = [v.value for k,v in sections if k.value == "policyRules"]
    rows = []
    seen = set()
    for entry, node in zip(entries, nodes, strict=True):
        key = entry["name"]
        if not key or key in seen or ("spec" in entry) == ("yaml" in entry):
            raise ValueError("KubeArmor name or reference")
        seen.add(key)
        if "yaml" in entry:
            blob = read_blob(entry["yaml"])
            if hashlib.sha256(blob).hexdigest() != LINK_SHA256:
                raise ValueError("KubeArmor linked file differs from the pin")
            spec = yaml.safe_load(blob)["spec"]
            origin = "Referenced"
        else:
            spec = entry["spec"]
            origin = "Inline"
        targets = []
        forms = {"exec":set(), "file":set()}
        evidence = []
        for field, event in (("process","exec"), ("file","file"), ("network","network")):
            if not spec.get(field):
                continue
            targets.append(event)
            if field == "network":
                evidence.append("network")
                continue
            for match, values in spec[field].items():
                kind, pathkey = {"matchDirectories":("prefix","dir"),
                                 "matchPaths":("exact","path"),
                                 "matchPatterns":("glob","pattern")}[match]
                if not values:
                    raise ValueError("empty selector list")
                for value in values:
                    text = value[pathkey]
                    if not text.startswith("/") or (kind != "glob" and any(c in text for c in "*?[")):
                        raise ValueError("unreviewed path form")
                forms[event].add(kind)
                evidence.append(f"{field}.{match} ({len(values)})")
        if not targets:
            raise ValueError("unreviewed operation class")
        rows.append(dict(key=key, line=node.start_mark.line+1, targets=targets,
                         exec_forms=sorted(forms["exec"]), file_forms=sorted(forms["file"]),
                         reason=origin+" specification, "+", ".join(evidence)+"."))
    return rows
