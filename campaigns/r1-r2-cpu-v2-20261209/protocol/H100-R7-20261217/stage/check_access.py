"""Opt-in public check. Read at most 16 bytes from each selected model shard."""
from argparse import ArgumentParser
import os,json
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, Request
from urllib.error import HTTPError,URLError
from urllib.parse import urlsplit
import stage as s

def run():
    cli=ArgumentParser()
    cli.add_argument("--public-range",action="store_true",required=True)
    cli.parse_args()
    opener=build_opener(ProxyHandler({}),s.Restricted())
    files=s.entries(Path(__file__).with_name("inputs.json"))
    for entry in sorted((e for e in files if "sha256" in e),key=lambda e:e["name"]):
        url=f'https://huggingface.co/{s.NAME}/resolve/{s.REV}/{entry["name"]}'
        outcome={"file":entry["name"]}
        try:
            request=Request(url,headers={"Range":"bytes=0-15","Accept-Encoding":"identity"})
            with opener.open(request,timeout=8) as resp:
                cr=resp.headers.get("Content-Range")
                outcome.update(status=resp.status,host=urlsplit(resp.geturl()).hostname,
                               range_ok=resp.status==206 and cr==f'bytes 0-15/{entry["size"]}')
                if outcome["range_ok"]:
                    outcome.update(bytes_read=len(resp.read(16)))
        except HTTPError as exc:
            outcome.update(error="HTTPError",code=exc.code)
            exc.close()
        except URLError as exc:
            outcome.update(error=type(exc.reason).__name__)
        except Exception as exc:
            outcome.update(error=type(exc).__name__)
        print(json.dumps(outcome,sort_keys=True),flush=True)

if __name__=="__main__":
    run()
