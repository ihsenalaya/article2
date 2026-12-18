"""Recount the D8 and D10 public inference ledger, including the held attempt.

The commitment covers the exact public content with SHA-256 of each UTF-8
Pod UID. Report verification and delivery are recorded outcomes. The public
ledger contains digests of the private receipts and verification archives.
It cannot replay signature checks, recertify controls, inspect plaintext,
or independently demonstrate the absence of a fourth decryption.
"""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re


# Canonical public projection of the closed ledger, before publication.
PROJECTION = "91399d9fa42c81ce50937db57d04546e606cf38535d19c5eb2ad2a0243574930"
DIGESTS = {"attempt_sha256", "receipts_sha256", "archived_verifications",
           "pod_uid_sha256", "verification_sha256"}
BASE = DIGESTS | {"series", "slot", "classifications", "lots_decrypted",
                  "verified_reports", "fourth_released"}
REVOKE = {"deletion_sha256", "reply_sha256"}
CHECKS = dict(signature_verified=True, valid=True, authorized_and_compliant=True,
              reason="D.revoked", key4=False, decrypted4=False)


def require(ok, label):
    if not ok:
        raise ValueError("D8/D10: " + label)


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate JSON key")
    return result


def fields(obj, expected):
    for k, v in expected.items():
        require(type(obj.get(k)) is type(v) and obj[k] == v, "unexpected " + k)


def hashes(obj, keys, seen):
    for k in keys:
        v = obj[k]
        require(type(v) is str and re.fullmatch("[a-f0-9]{64}", v)
                and v != "0"*64 and v not in seen, "malformed or reused " + k)
        seen.add(v)


def closures(closed, seen):
    require(set(closed) == {"D8", "D10"}, "closure set")
    previous = None
    for series in ("D8", "D10"):
        record = closed[series]
        fields(record, dict(controller_exit=int(series == "D8"), incident=series == "D8",
                            reported="PowerState/deallocated"))
        hashes(record, {"lease_sha256", "view_sha256", "ledger_sha256"}, seen)
        at = datetime.strptime(record["utc"], "%Y-%m-%dT%H:%M:%SZ")
        elapsed, cost = record["elapsed_s"], record["estimated_compute_usd"]
        require(type(elapsed) in (float, int) and type(cost) in (float, int) and
                0 < elapsed and 0 < cost and abs(elapsed * 6.98 / 3600 - cost) <= .00006,
                "closure elapsed time or estimated compute")
        require(previous is None or (at - previous).total_seconds() >= elapsed,
                "overlapping or reversed closures")
        previous = at


def recount(t):
    fields(t, dict(complete=True, unexpected=[], series=["D8", "D10"]))
    seen = set()
    closures(t["closed"], seen)
    held, rows = t["held"], t["detail"]
    require(type(held) is list and len(held) == 1, "held attempt count")
    fields(held[0], dict(series="D8", slot="D3-F-valid-06", rc=1))
    require(type(rows) is list and len(rows) == 20, "evaluable count")

    positive, revoked = [], []
    for i, row in enumerate(rows):
        rev = i >= 10
        number = i % 10 + 1
        stem = "D4-F-revoke" if rev else "D3-F-valid"
        suffix = "-R1" if not rev and number == 6 else ""
        slot = f"{stem}-{number:02d}{suffix}"
        require(set(row) == (BASE | REVOKE | set(CHECKS) if rev else BASE), "row schema")
        fields(row, dict(series="D8" if i < 5 else "D10", slot=slot,
                         lots_decrypted=3 if rev else 10, classifications=30 if rev else 100,
                         fourth_released=False if rev else None))
        hashes(row, DIGESTS | REVOKE if rev else DIGESTS, seen)
        count = row["verified_reports"]
        require(type(count) is int and count > 0, "missing verified reports")
        if rev:
            # Positive report checks coexist with the independent D revocation.
            fields(row, CHECKS)
            revoked.append(row)
        else:
            positive.append(row)

    def total(group, key):
        return sum(row[key] for row in group)

    counts = dict(formal_attempts=len(held)+len(rows), formal_evaluable=len(rows),
                  positive=len(positive), revocations=len(revoked),
                  positive_deliveries=total(positive, "lots_decrypted"),
                  positive_outputs=total(positive, "classifications"),
                  no_key4=sum(r["key4"] is False and r["fourth_released"] is False for r in revoked),
                  no_decryption4=sum(r["decrypted4"] is False for r in revoked),
                  verified_reports=total(rows, "verified_reports"))
    fields(t, counts)
    return dict(counts, held=held, positive_reports=total(positive, "verified_reports"),
                revocation_reports=total(revoked, "verified_reports"),
                pre_revocation_lots=total(revoked, "lots_decrypted"),
                pre_revocation_outputs=total(revoked, "classifications"),
                receipt_digests=len(rows), missing=20-len(rows))


def check(raw):
    obj = json.loads(raw, object_pairs_hook=unique)
    totals = recount(obj)
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False).encode("utf-8")
    require(hashlib.sha256(encoded).hexdigest() == PROJECTION, "projection commitment")
    return totals


def run(root: Path):
    """Return recomputed public totals or raise ValueError."""
    try:
        path = root / "inference.json"
        require(path.is_file() and not path.is_symlink(), "expected regular inference file")
        return check(path.read_bytes())
    except (OSError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError("D8/D10: malformed or missing evidence") from exc


def self_test(root: Path):
    """Reject single and compensating mutations in memory without modifying the input."""
    run(root)
    raw = (root / "inference.json").read_bytes()
    mutations = [
        lambda t: t["detail"].pop(),
        lambda t: t["detail"].append(t["detail"][0]),
        lambda t: t["held"].clear(),
        lambda t: t["held"][0].update(rc=True),
        lambda t: t["detail"][5].update(slot="D3-F-valid-06"),
        lambda t: t["detail"][5].update(series="D8"),
        lambda t: t["detail"][1].update(pod_uid_sha256=t["detail"][0]["pod_uid_sha256"]),
        lambda t: t["detail"][1].update(receipts_sha256=t["detail"][0]["receipts_sha256"]),
        lambda t: t["detail"][1].update(archived_verifications=""),
        lambda t: t["detail"][1].update(verification_sha256="f"*64),
        lambda t: t["detail"][1].update(uid="forbidden"),
        lambda t: t["detail"][2].update(classifications=99),
        lambda t: t["detail"][2].update(lots_decrypted=9),
        lambda t: t["detail"][10].update(fourth_released=0),
        lambda t: t["detail"][10].update(key4=True),
        lambda t: t["detail"][10].update(decrypted4=True),
        lambda t: t["detail"][10].update(reason="other"),
        lambda t: t["detail"][10].update(signature_verified=False),
        lambda t: t["detail"][10].update(valid=False),
        lambda t: t["detail"][10].update(authorized_and_compliant=False),
        lambda t: t["detail"][11].update(reply_sha256=t["detail"][10]["reply_sha256"]),
        lambda t: t["detail"][10].update(deletion_sha256="0"*64),
        lambda t: t["closed"]["D8"].update(incident=False),
        lambda t: t["closed"]["D10"].update(controller_exit=1),
        lambda t: t.update(formal_attempts=20),
        lambda t: t.update(verified_reports=t["verified_reports"]+1),
        lambda t: t.update(complete=False),
        lambda t: t.update(unexpected=["extra"]),
        lambda t: (t["detail"][0].update(verified_reports=t["detail"][0]["verified_reports"]+1),
                   t["detail"][1].update(verified_reports=t["detail"][1]["verified_reports"]-1)),
    ]
    for i, mutate in enumerate(mutations):
        data = json.loads(raw)
        mutate(data)
        try:
            check(json.dumps(data))
        except ValueError:
            continue
        raise AssertionError(f"mutation {i+1} accepted")
    try:
        check('{"complete":true,' + raw.decode("utf-8").lstrip()[1:])
    except ValueError:
        return len(mutations)+1
    raise AssertionError("duplicate key accepted")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    result = run(args.root)
    if args.self_test:
        result["mutations_rejected"] = self_test(args.root)
    print(json.dumps(result, sort_keys=True))
