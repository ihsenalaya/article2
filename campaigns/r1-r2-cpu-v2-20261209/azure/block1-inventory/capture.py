"""Capture one startup inventory of the tagged four-VM campaign, then verify deallocation."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
from pathlib import Path
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from deallocate import EXPECTED, GROUP
from pilot_session import interrupt

def az(*args, timeout=300):
    return json.loads(subprocess.check_output(["az", *args, "-o", "json", "--only-show-errors"], timeout=timeout) or "null")

def main(out):
    acct = az("account","show","--query","{id:id,name:name,state:state,default:isDefault}")
    if (acct["name"],acct["state"],acct["default"]) != ("FHIR","Enabled",True):
        raise ValueError("unexpected default subscription")
    out.mkdir(exist_ok=False)
    stop = [sys.executable,str(HERE.parent/"deallocate.py"),"--subscription",acct["id"]]
    subprocess.run([*stop,"--verify-only","--out",out/"initial.jsonl"],check=True)
    records = [json.loads(l) for l in (out/"initial.jsonl").read_text().splitlines()]
    machines, = [r["machines"] for r in records if r["event"] == "inventory_verified"]
    off = {r["name"] for r in records if r["event"] == "instance_status" and r["power_states"] == ["PowerState/deallocated"]}
    if {m["name"]:m["size"] for m in machines} != EXPECTED or off != set(EXPECTED):
        raise ValueError("expected four idle dedicated campaign machines")
    args = ["--subscription",acct["id"],"-g",GROUP]
    guest = "set -eu\npython3 - <<'PYTHON'\n" + (HERE/"guest.py").read_text() + "\nPYTHON"
    def capture(node):
        response = az("vm","run-command","invoke",*args,"-n",node,"--command-id","RunShellScript","--scripts",guest,timeout=420)
        messages = "\n".join(x["message"] for x in response["value"])
        rows = [json.loads(line.split(" ",1)[1]) for line in messages.splitlines() if line.startswith("RG_INVENTORY ")]
        if len(rows) != 1 or rows[0]["node"] != node:
            (out/(node+".diagnostic.txt")).write_text(messages)
            raise RuntimeError(f"{node}: missing inventory")
        (out/(node+".json")).write_text(json.dumps(rows[0],indent=2)+"\n")
    signal.signal(signal.SIGTERM, interrupt)
    def stamp(): return datetime.now(timezone.utc).isoformat()
    result = {"formal":False,"started_utc":stamp(),"completed":[],"errors":{}}
    try:
        for node in EXPECTED:
            az("vm","start",*args,"-n",node,"--no-wait")
        with ThreadPoolExecutor(max_workers=4) as pool:
            def running(node):
                for _ in range(32):
                    states = az("vm","get-instance-view",*args,"-n",node,"--query","instanceView.statuses[].code")
                    if "PowerState/running" in states:
                        return
                    time.sleep(5)
                raise TimeoutError(node)
            list(pool.map(running, EXPECTED))
            captures = {pool.submit(capture,n):n for n in EXPECTED}
            for job in as_completed(captures):
                n = captures[job]
                try:
                    job.result()
                    result["completed"].append(n)
                except Exception as exc:
                    result["errors"][n] = type(exc).__name__
        if result["errors"]:
            raise RuntimeError("some guest observations failed")
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        result["deallocation_exit"] = subprocess.run([*stop,"--out",out/"deallocation.jsonl"]).returncode
        result["finished_utc"] = stamp()
        (out/"session.json").write_text(json.dumps(result,indent=2)+"\n")
        if result["deallocation_exit"]:
            raise RuntimeError("deallocation unconfirmed")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out",type=Path)
    main(parser.parse_args().out)
