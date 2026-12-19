"""Read the public RuntimeGuard archive without launching any workload."""

import argparse
import csv
import io
import json
import math
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN = "campaigns/r1-r2-cpu-v2-20261209/"
EXPERIMENTS = CAMPAIGN + "experiments/"
HCPU = EXPERIMENTS + "HCPU/"
LIVE = HCPU + "E10-live-20261218-D1/"
REVISIONS = {
    "v1": "bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4",
    "cpu": "8f47a9870d967d0fa9ccf41c5b84b6151c914bed",
    "h100": "9bb6cb9e3ef8aa351f7d108b515e9e1af0f0e4f7",
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def totals(rows, *columns):
    return tuple(sum(int(row[key]) for row in rows) for key in columns)


def unique(rows, key, size):
    require(len(rows) == len({row[key] for row in rows}) == size,
            f"{key} : {size} identifiants distincts attendus")


def decisions(rows):
    # These are the recorded statuses, not a local signature verification.
    formal = [r for r in rows if not r["slot"].startswith("check-")]
    prefix = formal[0]["slot"].split("-")[0]
    count, controls = {"P": (40, 2), "T": (30, 3)}[prefix]
    unique(rows, "slot", count + controls)
    require({r["slot"] for r in formal} == {f"{prefix}-{i:03d}" for i in range(1, count + 1)}
            and all(r["Ed25519"] == "verified" for r in rows), "registre des décisions")
    return f"{count} décisions consignées et {controls} contrôles distincts"


def a3(rows):
    unique(rows, "concurrency", 3)
    require({int(r["concurrency"]): int(r["n_main"]) for r in rows}
            == {1: 5, 10: 50, 50: 250}, "effectifs A3 par niveau")
    return "305 démarrages retenus à 3 niveaux de concurrence"


def b1(rows):
    unique(rows, "run_id", 4)
    require(all(int(r["observed_in_evidence"]) - int(r["attempted"]) ==
                int(r["excess_observed_minus_attempted"]) == 26 for r in rows), "écarts B1")
    require(all(r["node_drop_count_before"] == "0" and r["node_drop_count_after"] == ""
                and r["node_drop_delta"] == "" and r["drop_fraction_evaluable"] == "False"
                for r in rows), "état des compteurs historiques B1")
    return "4 archives, excédent de 26 ouvertures chacune, attribution inconnue, taux de perte indéterminé"


def e9(rows):
    unique(rows, "slot", 48)
    counts = Counter(r["condition"] for r in rows)
    require(len(counts) == 16 and set(counts.values()) == {3}, "plan E9")
    subset = [r for r in rows if r["condition"] == "U10"]
    require(totals(subset, "confirmed_by_end", "updates") == (774, 5400), "E9 U10")
    return "48 déploiements, 774/5 400 mises à jour confirmées dans les fenêtres U10"


def f1(rows):
    unique(rows, "attempt", 240)
    require(len({r["block"] for r in rows}) == 30 and
            totals(rows, "attempted", "completed", "errors") == (480000, 480000, 0), "F1")
    return "30 blocs, 240 mesures, 480 000 exécutions"


def f4(rows):
    require(len(rows) == 16 and totals(rows, "trials", "attempts", "completed", "errors")
            == (48, 270000, 270000, 0), "F4")
    return "48 essais, 270 000 exécutions"


def configmap(rows):
    metrics = ("pairs", "states", "linked_pairs", "active", "both_named", "size_errors")
    groups = {("D1", "same"), ("D1", "move"), ("E4", "restart"), ("E4", "move")}
    require(len(rows) == 8, "huit lignes attendues")
    for period, expected in (("original", (60, 120, 13, 26, 19, 94)),
                             ("follow-up", (60, 120, 60, 120, 17, 0))):
        cohort = [r for r in rows if r["period"] == period]
        require({(r["study"], r["group"]) for r in cohort} == groups
                and totals(cohort, *metrics) == expected, f"ConfigMap {period}")
    return "13/60 puis 60/60 paires liées, 17/60 avec les deux cgroups nommés au suivi"


def corpus(rows):
    expected = {"KubeArmor": (5, 2, 3, 0, 5), "Tetragon": (14, 6, 3, 2, 11),
                "Falco": (25, 11, 7, 3, 21)}
    require({row["source"] for row in rows} == set(expected), "catalogues CORPUS")
    for source, counts in expected.items():
        units = [row for row in rows if row["source"] == source]
        unique(units, "key", counts[0])
        flags = [(int(r["exec"]), int(r["file"]), int(r["network"])) for r in units]
        require(all(v in (0, 1) for row in flags for v in row), "indicateurs CORPUS")
        # A unit with several target families contributes only once to the last column.
        observed = (len(units), *map(sum, zip(*flags)), sum(any(row) for row in flags))
        require(observed == counts, f"CORPUS {source}")
    return "au moins une cible dans 5/5 unités KubeArmor, 11/14 Tetragon et 21/25 Falco"


def d1_leaf(rows):
    expected = {(group, str(rep), side) for group in ("same", "move")
                for rep in range(1, 11) for side in ("first", "second")}
    require(len(rows) == 40 and {(r["group"], r["repetition"], r["side"]) for r in rows}
            == expected, "20 paires D1-LEAF")
    second = Counter()
    for row in rows:
        measured = row["measured_cgroup"]
        require(measured and measured == row["signed_cgroup"]
                and all(row[k] == "True" for k in ("direct", "linked", "policy_active",
                                                    "signature_valid", "allowed")),
                "attribution D1-LEAF")
        require((measured == row["applied_first"]) != (measured == row["applied_second"]),
                "ordre D1-LEAF")
        second[row["group"]] += measured == row["applied_second"]
    require(second == {"same": 14, "move": 8}, "secondes positions D1-LEAF")
    return "20 paires, 40/40 cgroups concordants dont 22 en deuxième position"


def h0(rows):
    unique(rows, "engine", 4)
    require(totals(rows, "reports", "live", "valid", "signatures") == (100, 92, 100, 100),
            "rapports A11")
    require({r["engine"]: (int(r["outputs"]), int(r["denied_events"])) for r in rows} ==
            {"grant": (0, 0), "withhold": (0, 1), "transformers": (4, 0), "vllm": (4, 0)},
            "contrôles H0")
    return "2 contrôles GPU, 4 sorties par moteur, 100 rapports dont 92 reçus en direct"


def q7(pairs, endpoints):
    grouped = defaultdict(list)
    for row in pairs:
        delta = int(row["guard_ns"]) - int(row["control_ns"])
        require(delta == int(row["delta_ns"]), "différence Q7 par paire")
        grouped[row["phase"], row["metric"]].append(delta)
    target = {}
    for phase, docs, batches in (("main", 300, 30), ("pilot", 20, 2)):
        target[phase, "classification_ns"] = docs
        for metric in ("release_ns", "completion_ns", "unwrap_decrypt_ns", "consume_ns"):
            target[phase, metric] = batches
    require(len(endpoints) == len(target) and set(grouped) == set(target), "groupes Q7")
    for row in endpoints:
        key = row["phase"], row["metric"]
        values = grouped[key]
        require(len(values) == target.pop(key) == int(row["pairs"]) and
                math.isclose(mean(values), float(row["delta_ns"]), rel_tol=0, abs_tol=1e-5),
                f"effectif ou moyenne Q7 {key}")
        if key[0] == "main":
            require(row["precision_target_met"] == "False" and
                    float(row["relative_half_width"]) > 0.01, "précision Q7")
    return "300 paires de documents et 20 pilotes, 5 moyennes par série, précision de 1 % non atteinte"


def q8(rows, coverage):
    unique(rows, "session", 8)
    inventory = coverage["functional_inventory"]
    require(totals(rows, "deliveries", "classifications") == (80, 800)
            and inventory["documented"] == 8 and inventory["planned"] == 240,
            "inventaire D1 initial")
    return "8 sessions, 80 remises et 800 classifications dans le périmètre initial D1"


def d12(gpu, inference):
    devices = gpu["observations"]
    unique(devices, "slot", 20)
    require(Counter((r["arm"], r["effect"]) for r in devices) ==
            {("grant", "opened"): 10, ("withhold", "EPERM"): 10} and
            all(r["expected_effect_and_report"] is True for r in devices) and
            len(gpu["controls_excluded"]) == 2, "ouvertures D2D")
    sessions = inference["detail"]
    unique(sessions, "slot", 20)
    require(len(inference["held"]) == 1 and inference["formal_attempts"] == 21,
            "tentatives D3/D4")
    counts = Counter((r["slot"][:2], r["classifications"], r["lots_decrypted"],
                      r["fourth_released"]) for r in sessions)
    require(counts == {("D3", 100, 10, None): 10, ("D4", 30, 3, False): 10},
            "résultats D3/D4")
    return "20 ouvertures D2D, 10 sessions D3 et 10 D4 sans quatrième clé pour D4"


def n10(data):
    rows = data["observations"]
    unique(rows, "id", 11)
    formal = [r for r in rows if r["excluded"] is False]
    require(len(formal) == data["verified"] == 10 and
            all(r["batches"] == 3 and r["expected_chain"] is True and
                r["decrypted"] is False for r in formal), "observations N10")
    return "10 essais formels, un pilote exclu, aucun quatrième lot déchiffré"


def p1(results, session):
    outcomes = ("RequestNotAuthorized", "Approved", "Approved", "VMReferenceMismatch",
                "GPUReferenceMismatch", "GPUProofMissing", "VMProofMissing")
    require(len(results) == 7 and session["formal_reservations"] ==
            session["formal_verified_by_driver"] == 6 and session["status"] == "complete",
            "inventaire P1/P9")
    for case, outcome in enumerate(outcomes, 1):
        row = results[str(case)]
        require(row["expected"] == row["observed"] == outcome and row["state"] == "complete"
                and row.get("reservation") == (None if case == 1 else "P9"), f"P1 cas {case}")
    return "1 décision CPU, 6 cas H100 sur P9 dont 2 approbations et 4 refus"


# Map the publication containing each guide to its optional arithmetic control.
# All paths below are relative to the repository, independent of the current cwd.
HIST = "artifacts/experiments/"
CPU_GUIDES = {
    "QCPU": "qcpu/cloud/README.md",
    "TIMING": "qcpu/timing/README.md",
    "G2": "formal/block1-direct-a1/replay/README.md",
    "REREAD": "historical/README.md",
}
D12 = HCPU + "E10-20261218-D12/"
P1 = HCPU + "E10-owner-P1/"
Q7 = LIVE + "q7/analysis/"
Q8 = LIVE + "q8/analysis/"


def catalog():
    """Each entry is (publication, guide, check function, input files)."""
    entries = {
        "V1": ("v1", "artifacts/EXPERIMENTS_MASTER_REPORT.md", None, ()),
        "V1-PHASES": ("v1", HIST + "bpf-lsm-20260815-phased/summary.md", None, ()),
        "V1-COST": ("v1", "artifacts/bpf_lsm_enforcement_overhead/README.md", None, ()),
    }
    for key, name in (("A1-A5", "closure"), ("B1-B3", "observation-completeness"),
                      ("C1-C5", "revocation"), ("D1", "pod-recreation"), ("E1-E4", "scale"),
                      ("F1-F4", "performance"), ("G1-G3", "bpf-lsm"),
                      ("Q15", "control-plane-tampering")):
        entries["V1-" + key] = ("v1", HIST + name + "/README.md", None, ())
    for key, path in CPU_GUIDES.items():
        entries[key] = ("cpu", CAMPAIGN + path, None, ())

    def cpu(key, directory, doc="README.md", check=None, source=None):
        base = EXPERIMENTS + directory + "/"
        entries[key] = ("cpu", base + doc, check, (base + source,) if source else ())

    cpu("P", "P/P00-R3-20261215", "README.md", decisions, "decision-checks.csv")
    cpu("T", "T/T00-R1-20261216", "README.md", decisions, "decision-checks.csv")
    cpu("S", "S/S00-R4-20261216-H")
    cpu("S8", "S/S8-R1-20261217-C")
    cpu("R", "R/R00-R2-20261217-A")
    cpu("REXT-A", "REXT/REXT-R2-20261217-A")
    cpu("REXT-B", "REXT/REXT-R2-20261217-B")
    cpu("CORPUS", "CORPUS/CORPUS-R1-20261219", "README.md", corpus, "results/units.csv")
    cpu("E2", "E2/E2-R2-20261217-A")
    cpu("E3", "E3/E3-R2-20261217-B")
    cpu("E4-ID", "E4/E4-ID-20261219", "REPRODUCE.md")
    cpu("E5", "E5/E5-R2-20261217-A")
    cpu("E6", "E6/E6-R2-20261217-A")
    cpu("V22", "V22/V22-R2-20261217-C")
    cpu("E78", "E78/E78-R2-20261218-B")
    cpu("E9", "E9/E9-R1-20261218", "REPRODUCE.md", e9, "results/deployment.csv")
    cpu("F1", "F1/F1-R1-20261219", "REPRODUCE.md", f1, "results/trials.csv")
    cpu("F4", "F4/F4-R1-20261218", "REPRODUCE.md", f4, "results/cells.csv")
    cpu("A3", "A3/A3-R1-20261219", "REPRODUCE.md", a3, "results/a3_levels.csv")
    cpu("B1", "B1/B1-R2-20261218-C")
    cpu("B1-OFFLINE", "B1/B1-OFFLINE-20261219", "REPRODUCE.md", b1, "results/historical_runs.csv")
    cpu("LEGACY", "LEGACY/LEGACY-R1-20261218", "REPRODUCE.md")
    cpu("D1", "D1/D1-20261219", "REPRODUCE.md")
    cpu("D1-LEAF", "D1/D1-LEAF-20261219", "README.md", d1_leaf, "attribution/states.csv")
    cpu("CONFIGMAP", "ConfigMap-20261219", "REPRODUCE.md", configmap, "summary.csv")

    def gpu(key, path, check=None, *files):
        entries[key] = ("h100", CAMPAIGN + path, check, files)

    gpu("AUGUST", "review/HCPU/H100-20260810.md")
    gpu("HCPU", "protocol/HCPU-R1-20261217/README.md")
    gpu("R7", "protocol/H100-R7-20261217/README.md")
    gpu("H0", "protocol/H100-launch-20261218-A11/README.md", h0,
        HCPU + "H100-launch-20261218-A11/counts.csv")
    gpu("C1", "protocol/E10-local-20261218-C1/README.md")
    gpu("C2", "protocol/E10-vtpm-20261218-C2/README.md")
    gpu("Q7", "protocol/E10-live-20261218-D1/plan/summary/README.md", q7,
        Q7 + "pairs.csv", Q7 + "endpoints.csv")
    gpu("Q8", "review/HCPU/E10-live-20261218-D1/README.md", q8,
        Q8 + "valid-sessions.csv", LIVE + "coverage.json")
    gpu("D12", "protocol/E10-20261218-D12/README.md", d12,
        D12 + "gpu.json", D12 + "inference.json")
    gpu("N10", "experiments/HCPU/E10-network-20261219-N10/README.md", n10,
        HCPU + "E10-network-20261219-N10/acquisition.json")
    gpu("P1", "experiments/HCPU/E10-owner-P1/README.md", p1,
        P1 + "results.json", P1 + "P9-session.json")
    gpu("P1-EXT", "experiments/HCPU/E10-owner-P1-extensions/README.md")
    return entries


def read(path, use_git):
    if use_git:
        # A partial clone must never fetch missing objects during offline replay.
        result = subprocess.run(
            ["git", "cat-file", "blob", "HEAD:" + path], cwd=ROOT, capture_output=True,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""})
        if result.returncode:
            raise ValueError(f"objet Git local indisponible : {path}")
        return result.stdout.decode("utf-8-sig")
    return (ROOT / path).read_text(encoding="utf-8-sig")


def parse(path, use_git):
    text = read(path, use_git)
    if path.endswith(".csv"):
        return list(csv.DictReader(io.StringIO(text)))
    return json.loads(text)


def run(args=None):
    entries = catalog()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["list", "check"])
    parser.add_argument("ids", nargs="*", type=str.upper, help="IDs, tous par défaut")
    parser.add_argument("--git", action="store_true", help="lire les objets locaux de HEAD")
    parser.add_argument("--json", action="store_true", help="sortie JSON")
    opts = parser.parse_intermixed_args(args)
    unknown = set(opts.ids) - entries.keys()
    if unknown:
        parser.error("ID inconnu : " + ", ".join(sorted(unknown)))
    failed = False
    output = []
    for key in dict.fromkeys(opts.ids or entries):
        family, guide, control, files = entries[key]
        rev = REVISIONS[family]
        record = dict(id=key, publication=rev, guide=guide, sources=files,
                      url=f"https://github.com/ihsenalaya/article2/blob/{rev}/{guide}")
        label = "MESURE" if control else "DOC"
        if opts.command == "check":
            try:
                require(read(guide, opts.git).strip(), "guide vide")
                if control:
                    record["result"] = control(*(parse(p, opts.git) for p in files))
                    label = "OK"
            except (OSError, ValueError, LookupError, TypeError, csv.Error) as err:
                failed = True
                record["error"] = str(err)
                label = "ÉCHEC"
        record["status"] = label
        output.append(record)
        if not opts.json:
            detail = record.get("error", record.get("result", guide))
            print(f"{key:14} {label:7} {detail}")
    if opts.json:
        print(json.dumps(output, ensure_ascii=False, indent=2))
    return int(failed)


if __name__ == "__main__":
    sys.exit(run())
