"""Reproduce the temporary Tetragon 1.7.1 manifest from the campaign's pinned E78 inputs."""
from pathlib import Path
import json
import yaml


def render(folder):
    folder=Path(folder)
    deps=json.loads((folder/"tool-images.json").read_bytes())
    docs=[d for d in yaml.safe_load_all((folder/"tetragon-1.7.1.yaml").read_text()) if d]
    for d in docs:
        if d["kind"] not in ("DaemonSet","Deployment"):
            continue
        spec=d["spec"]["template"]["spec"]
        for c in spec["containers"]+(spec.get("initContainers") or []):
            tag=c["image"]
            rec,=[r for r in deps.values() if r["tag"]==tag]
            c["image"]=tag.rsplit(":",1)[0]+"@"+rec["local_id"]
            c["imagePullPolicy"]="IfNotPresent"
        spec["tolerations"]=[dict(operator="Exists")]
        if d["kind"]=="DaemonSet":
            assert not spec.get("affinity")
            hosts=["runtimeguard-worker-a","runtimeguard-worker-b"]
            term=dict(matchExpressions=[dict(key="kubernetes.io/hostname",operator="In",values=hosts)])
            spec["affinity"]={"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[term]}}}
        else:
            spec["nodeSelector"]={"kubernetes.io/hostname":"runtimeguard-control-plane"}
    return json.dumps(docs,sort_keys=True,indent=2)+"\n"


if __name__=="__main__":
    import sys
    print(render(sys.argv[1]),end="")
