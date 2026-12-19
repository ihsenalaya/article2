"""Produce reviewer tables from exactly one accepted receipt per LEGACY position."""
import csv
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import re
from statistics import mean, median, stdev

from overlap import running_state
from plan import plan

NS = 10**9
T975 = (None, None, 12.706204736, 4.302652730, 3.182446305, 2.776445105)
STAGES = ("assigned", "running", "ready", "decision", "active")
FAILURES = ("create_failed", "assignment_timeout", "decision_failed", "convergence_timeout")
FIELDS = ("created", *STAGES, *FAILURES, "assignment_seen_after_timeout", "processes_observed")
COUNTERS = ("generated", "emitted", "dropped", "residual")
FILES = ("deployments.csv", "uids.csv", "e4_reports.csv", "clocks.csv", "estimates.csv", "tables.md")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def ratio(count, denominator):
    return count / denominator if denominator else None


def counter_values(d, scope):
    check(all(type(d[k]) is int and d[k] >= 0 for k in COUNTERS[:3]), "missing or invalid counter")
    check(d["residual"] == d["generated"] - d["emitted"] - d["dropped"], "counter residual")
    return {scope+"_"+k: d[k] for k in COUNTERS}


def check_activation(m, n):
    details = m["details"]
    check(len(details) == m["requested"] == n and len({d["name"] for d in details}) == n, "roster")
    uids = [d["uid"] for d in details if d["uid"]]
    check(len(set(uids)) == len(uids) == m["created"], "created UID count")
    for d in details:
        check(d["outcome"] in FAILURES + ("active",)
              and (d["outcome"] == "create_failed") == (d["uid"] is None)
              and (d["outcome"] == "active") == (d["active_ms"] is not None), "UID outcome")
        for stage in STAGES:
            delay = d[stage+"_ms"]
            check(delay is None or math.isfinite(delay) and delay >= 0, "negative or nonfinite delay")
    for k in STAGES:
        check(sum(d[k+"_ms"] is not None for d in details) == m[k], "stage count " + k)
    for k in FAILURES:
        check(sum(d["outcome"] == k for d in details) == m[k], "failure count " + k)
    check(sum(d["assignment_seen_after_timeout"] for d in details) == m["assignment_seen_after_timeout"],
          "late assignments")
    for key, statistic in (("mean", mean), ("median", median)):
        xs = [d["active_ms"] for d in details if d["active_ms"] is not None]
        check(m["activation_"+key+"_ms"] == (statistic(xs) if xs else None), "activation delay")
    return uids


def evidence(key, m, people, reports):
    e, app = m["e4"], m["appraisals"]
    left, right = e["window_ns"]
    first, last = e["trial_ns"]
    (a, b), (c, d) = e["counter_read_bounds_ns"]
    check(e["status"] == "evaluable" and e["attempt"] == key["attempt"]
          and e["requested"] == len(people) == 100, "E4 identity")
    check(first <= left < right <= last and right-left == 40*NS and a <= b <= left and right <= c <= d,
          "E4 window or counter bounds")
    states = {x["uid"]: x for x in e["by_uid"]}
    check(len(states) == len(e["by_uid"]) and states.keys() == people.keys(), "E4 UID coverage")
    life = {x["uid"]: x for x in m["lifecycles"]}
    check(len(life) == len(m["lifecycles"]) and life.keys() == people.keys(), "E4 lifecycle coverage")
    seen_cids = set()
    watch = m["watch"]
    gap_lo, gap_hi = watch["freeze_to_window_ns"]
    check(0 <= gap_lo <= gap_hi, "freeze-to-window bounds")
    per_uid, causes, rejected, seen = defaultdict(Counter), Counter(), set(), set()
    for r in m["audit"]:
        uid, digest = r["uid"], r["sha256"]
        check(uid in states and r["name"] == people[uid]["name"] and r["attempt"] == key["attempt"]
              and r["boot_id"] == e["boot_id"] and r["node"] == e["node"] and r["mode"] == "simulated"
              and digest not in seen and re.fullmatch("[0-9a-f]{64}", digest), "E4 report identity")
        seen.add(digest)
        check(not r["disagreements"] and r["valid"] is r["online_valid"]
              and r["valid"] is (not r["rejected_by"]), "appraisal mismatch")
        counts = per_uid[uid]
        counts["signed"] += 1
        counts["signature_verified"] += int(r["ed25519"] and r["digest_match"])
        lo = hi = None
        category = "rejected"
        if r["valid"]:
            lo, hi = r["signed_ns"]
            check(first <= lo <= hi < last and uid == r["reported_uid"], "invalid signer bounds")
            category = ("inside" if left <= lo and hi < right else
                        "boundary" if lo < right and hi >= left else "outside")
            counts["valid"] += 1
            counts[category] += 1
            if r["authorized_and_compliant"]:
                counts["positive"] += 1
                counts["positive_inside"] += int(category == "inside")
        else:
            rejected.add(digest)
            causes.update(r["rejected_by"])
            counts["rejected"] += 1
        reports.append({**key, **r, "signed_low_ns": lo, "signed_high_ns": hi,
                        "window_start_ns": left, "window_end_ns": right, "window_class": category})
    check(len(seen) == e["reports"] and sorted(rejected) == sorted(e["rejected_reports"]), "report totals")
    check({k[7:]: v for k, v in app.items() if k.startswith("reject_")} == dict(causes), "rejection checks")
    totals = Counter()
    for uid, state in states.items():
        counts = per_uid[uid]
        totals.update(counts)
        running = state["running"]
        record = life[uid]
        check(all(record[k] == e[k] for k in ("attempt", "node", "boot_id")) and
              running_state(record, e["window_ns"], e["trial_ns"], seen_cids) == running,
              "inconsistent container lifetime")
        verified = "yes" if counts["inside"] else "indeterminate" if counts["boundary"] else "no"
        check(running in ("yes", "no", "indeterminate") and state["verified_window"] == verified
              and state["verified_trial"] is bool(counts["valid"])
              and state["positive_window"] is bool(counts["positive_inside"]), "UID report classification")
        flags = dict(running=running == "yes", running_indeterminate=running == "indeterminate",
                     verified_trial=state["verified_trial"], verified_window=verified == "yes",
                     verified_window_indeterminate=verified == "indeterminate",
                     running_and_verified_window=running == verified == "yes",
                     positive_window=state["positive_window"])
        totals.update(flags)
        totals["running_and_verified_trial"] += int(running == "yes" and state["verified_trial"])
        totals["joint_upper"] += int(running != "no" and verified != "no")
        people[uid].update(running_40s=running, verified_trial=state["verified_trial"],
                           verified_40s=verified, positive_40s=state["positive_window"],
                           worker_boot_id=record["boot_id"], window_start_ns=left, window_end_ns=right,
                           observed_ns=record["observed_ns"], spans=record["spans"],
                           **({"span_"+k:v for k,v in record["spans"][0].items()}
                              if len(record["spans"]) == 1 else {}),
                           **{"reports_"+k: counts[k] for k in ("signed", "signature_verified", "valid",
                              "rejected", "positive", "inside", "boundary", "outside", "positive_inside")})
    for status in ("signed", "signature_verified", "valid", "rejected", "positive"):
        check(totals[status] == app[status], "report count " + status)
    for status in flags:
        check(totals[status] == e[status], "UID count " + status)
    return dict(worker=e["node"], worker_boot_id=e["boot_id"], trial_start_ns=first, trial_end_ns=last,
                freeze_gap_low_ns=gap_lo, freeze_gap_high_ns=gap_hi,
                **{"watch_"+k:v for k,v in watch.items()},
                window_start_ns=left, window_end_ns=right, counter_pre_low_ns=a, counter_pre_high_ns=b,
                counter_post_low_ns=c, counter_post_high_ns=d,
                running_40s=totals["running"], running_indeterminate=totals["running_indeterminate"],
                running_upper=totals["running"]+totals["running_indeterminate"],
                verified_trial=totals["verified_trial"], verified_40s=totals["verified_window"],
                verified_indeterminate=totals["verified_window_indeterminate"],
                verified_upper=totals["verified_window"]+totals["verified_window_indeterminate"],
                running_and_verified_trial=totals["running_and_verified_trial"],
                joint_40s=totals["running_and_verified_window"], joint_upper=totals["joint_upper"],
                positive_40s=totals["positive_window"],
                joint_per_running=ratio(totals["running_and_verified_window"], totals["running"]),
                **{"reports_"+k: v for k, v in app.items() if not k.startswith("reject_")},
                rejection_checks=dict(sorted(causes.items())),
                **counter_values(e["node_counter_delta"], "hold"))


def reconcile(receipts):
    roster = list(plan())
    check([r["slot"] for r in receipts] == [s["slot"] for s in roster], "expected 25 ordered formal slots")
    deployments, uids, reports, clocks = [], [], [], []
    seen_uids, attempts, archives = set(), set(), set()
    for r, s in zip(receipts, roster):
        m, profile, issuer = r["metrics"], r["profile"], r["issuer"]
        check(r["pilot"] is False and r["status"] == "ok" and m["slot"] == issuer["slot"] == s["slot"]
              and m["attempt"] == profile["attempt"] == issuer["attempt"] == r["attempt"]
              and r["attempt"] not in attempts and r["archive_sha256"] not in archives
              and re.fullmatch("[0-9a-f]{64}", r["archive_sha256"]), "attempt identity")
        attempts.add(r["attempt"])
        archives.add(r["archive_sha256"])
        key = dict(slot=r["slot"], series=s["series"], requested=s["pods"], repetition=s["repetition"],
                   attempt=r["attempt"])
        ids = check_activation(m, s["pods"])
        check(not seen_uids.intersection(ids), "UID reused between deployments")
        seen_uids.update(ids)
        sampled = set(profile["observed_uids"])
        check(sampled <= set(ids), "unknown profile UID")
        observations = [dict(**key, **d, profile_sampled=d["uid"] in sampled) for d in m["details"]]
        check(issuer["created"] == m["created"] and issuer["accepted"] == m["decision"], "issuer counts")
        check(m["clocks"] and all(0 <= c["width_ns"] == c["upper_ns"]-c["lower_ns"] <= 50_000_000
                                 for c in m["clocks"]), "clock bounds")
        clocks.extend({**key, **c} for c in m["clocks"])
        deployment = dict(**key, session=issuer["session"], archive_sha256=r["archive_sha256"],
                          available_before=m["available_before"], **{k:m[k] for k in FIELDS},
                          activation_mean_ms=m["activation_mean_ms"], activation_median_ms=m["activation_median_ms"],
                          activation_fraction=m["active"]/s["pods"], convergence_timeout_s=s["converge_timeout_s"],
                          profile_samples=profile["samples"], profile_max_gap_ns=profile["max_gap_ns"],
                          profile_observed_uids=len(sampled), profile_unsampled=profile["unsampled_processes"],
                          issuer_verified=issuer["verified_decisions"], issuer_accepted=issuer["accepted"],
                          anchors=len(m["clocks"]), widest_anchor_ns=max(c["width_ns"] for c in m["clocks"]),
                          **counter_values(m["node_counters"], "trial"))
        if s["series"] == "E4":
            deployment.update(evidence(key, m, {x["uid"]: x for x in observations}, reports))
        deployments.append(deployment)
        uids.extend(observations)
    return deployments, uids, reports, clocks


def estimates(deployments):
    grouped = defaultdict(list)
    for row in deployments:
        grouped[row["series"], row["requested"]].append(row)
    result = []
    for (series, n), trials in grouped.items():
        check(len(trials) == 5, "incomplete group")
        for field in trials[0]:
            if field in ("repetition", "requested", "convergence_timeout_s") or field.endswith("_ns"):
                continue
            available = [r for r in trials if r[field] is not None]
            values = [r[field] for r in available]
            if field not in ("activation_mean_ms", "activation_median_ms", "joint_per_running") and (
                    not values or type(values[0]) not in (int, float)):
                continue
            x = dict(series=series, requested=n, metric=field, deployments=5, n=len(values),
                     undefined=5-len(values), attempts=[r["attempt"] for r in available],
                     values=values, interval="descriptive_counts_or_ratios")
            if values:
                x.update(minimum=min(values), maximum=max(values), median=median(values), mean=mean(values))
            if len(values) > 1:
                x["sd"] = stdev(values)
            if field in ("activation_mean_ms", "activation_median_ms"):
                x["interval"] = "insufficient_repeats" if len(values) < 2 else "constant_sample"
                if x.get("sd", 0) > 0:
                    half = T975[len(values)] * x["sd"] / math.sqrt(len(values))
                    x.update(mean_ci95_low=x["mean"]-half, mean_ci95_high=x["mean"]+half,
                             interval="student_95_descriptive")
            result.append(x)
    return result


def display(value):
    return "—" if value is None else f"{value:.2f}" if isinstance(value, float) else str(value)


def table(headers, rows):
    def line(cells):
        return "| " + " | ".join(map(display, cells)) + " |"
    return "\n".join([line(headers), line(["---"]*len(headers)), *(line(row) for row in rows)])


def tables(deployments, summary):
    e4 = [r for r in deployments if r["series"] == "E4"]
    def fraction(r, k):
        return f"{r[k]}/{r['requested']}"
    def bounds(r, k, upper):
        return f"{r[k]}–{r[upper]}"
    def interval(x):
        if "mean_ci95_low" not in x:
            return "—"
        return f"[{x['mean_ci95_low']:.2f}, {x['mean_ci95_high']:.2f}]"
    rows = []
    for x in summary:
        if x["metric"] != "activation_mean_ms":
            continue
        group = [r for r in deployments if r["series"] == x["series"] and r["requested"] == x["requested"]]
        rows.append([x["series"], x["requested"], f"{sum(r['active'] for r in group)}/{5*x['requested']}",
                     f"{x['n']}/5", x.get("mean"), interval(x), x.get("median"), x.get("minimum"), x.get("maximum")])
    count = lambda k: sum(r[k] for r in e4)
    parts = [
        "# R2.12 · Historical scale experiments on worker A",
        f"In **{sum(r['running_40s'] == 100 for r in e4)}/5** E4 deployments, the evidence confirms that all "
        "100 application containers ran throughout the same 40 s. Every one of those 100 UIDs also had a valid report "
        f"in the same trial in **{sum(r['running_and_verified_trial'] == 100 for r in e4)}/5** deployments. "
        f"The stricter requirement of joint execution and reporting within the hold was met for all 100 UIDs in "
        f"**{sum(r['joint_40s'] == 100 for r in e4)}/5** deployments. "
        "These counts require affirmative evidence. The individual bounds below retain ambiguous cases.",
        "The worker had eight online vCPUs, with user space confined to logical CPUs 0 and 1, two SMT siblings. "
        "Kubernetes advertised eight CPUs and 110 Pod slots. The audit workload ran `sleep 3600`. "
        "These results apply to the constrained worker. They cannot establish performance on a native two-vCPU machine "
        "or behavior under a sustained stream of application requests.",
        "## Policy activation by population",
        "E1 comprised 20 deployments. Five independent E4 deployments used the same activation endpoint before a separate "
        "hold. The pilot measured from each creation request to receipt of the first matching policy list with an "
        "active decision and an enforcement readiness timestamp. Delays include signing, API and polling time. "
        "The Pod Ready condition is a separate observation.",
        table(["Series", "Pods", "Active / requested", "Means / planned", "Mean (ms)", "95% CI (ms)",
               "Median (ms)", "Min (ms)", "Max (ms)"], rows),
        "The delay statistics summarize equally weighted deployment means over observed activations. "
        "A deployment with no activations has no mean delay. The nominal two-sided Student interval uses replicate means "
        "and assumes independent, approximately normal means. With five repetitions it is descriptive. "
        "A dash denotes an undefined estimate or an interval with fewer than two observations or zero sample variance. "
        "Counts and bounded proportions are reported directly.",
        "## Individual deployments at the activation freeze",
        "Free slots were measured before submission. Each stage count uses all requested Pods as its denominator. "
        "The last two columns summarize only the activated subset. Running and Ready are first detections before the freeze.",
        table(["Slot", "Free slots", "Requested", "Created", "Assigned", "Running", "Ready", "Decisions",
               "Active", "Mean (ms)", "Median (ms)"],
              ([r[k] for k in ("slot", "available_before", "requested", "created", *STAGES, "activation_mean_ms",
                                "activation_median_ms")] for r in deployments)),
        "The four failure categories are mutually exclusive. A late assignment is a subset of placement timeouts. "
        "It leaves the original failure in place.",
        table(["Slot", "Create failure", "Placement timeout", "Decision failure", "Convergence timeout", "Late assignment"],
              ([r["slot"], *(r[k] for k in FAILURES), r["assignment_seen_after_timeout"]] for r in deployments)),
        "## E4 · Simultaneous execution and report coverage",
        "Each range gives a lower and upper UID count out of 100. The lower count requires an uninterrupted application "
        "lifetime or a valid report whose signing bounds are wholly inside the window, as applicable. "
        "The upper count includes candidates with uncertain boundary membership. Joint coverage requires both conditions "
        "for the same UID. The last column uses only UIDs definitely running for 40 s as its denominator.",
        table(["Repetition", "Running 40 s", "Valid in trial", "Running with trial report", "Valid in 40 s", "Joint in 40 s",
               "Joint / definitely running"],
              ([r["repetition"], bounds(r, "running_40s", "running_upper"), fraction(r, "verified_trial"),
                fraction(r, "running_and_verified_trial"), bounds(r, "verified_40s", "verified_upper"),
                bounds(r, "joint_40s", "joint_upper"),
                f"{r['joint_40s']}/{r['running_40s']}" if r["running_40s"] else "—"] for r in e4)),
        "The worker started its fixed interval after the pilot froze the activation results. "
        "The bounds on the gap between these events account for uncertainty across hosts. "
        "Worker times are monotonic within each recorded boot.",
        table(["Repetition", "Minimum gap (ms)", "Maximum gap (ms)", "Worker start (ns)", "Worker end (ns)"],
              ([r["repetition"], r["freeze_gap_low_ns"]/1e6, r["freeze_gap_high_ns"]/1e6,
                r["window_start_ns"], r["window_end_ns"]] for r in e4)),
        "## E4 · Appraisal of signed revisions",
        f"The verifier rejected {count('reports_rejected')} of {count('reports_signed')} signed revisions "
        "across the five trials. Revisions may repeat per UID. The positive count additionally requires authorization "
        "and compliance. The last column counts distinct UIDs with a positive revision definitely signed in the hold. "
        "The enrolled audit agent labelled its evidence mode simulated.",
        table(["Repetition", "Signed", "Signature verified", "Valid", "Rejected", "Positive", "Positive UIDs in 40 s"],
              ([r["repetition"], r["reports_signed"], r["reports_signature_verified"], r["reports_valid"],
                r["reports_rejected"], r["reports_positive"], fraction(r, "positive_40s")] for r in e4)),
        "## E4 · Worker event counters",
        "Each row uses direct reads bracketing the worker interval. Reads can include other activity on the node. "
        "Read span bounds use the endpoints of both counter reads. The residual is generated minus emitted minus dropped. "
        "Separate counter reads need not be atomic. A measured zero records an explicit observation.",
        table(["Repetition", "Shortest span (s)", "Longest span (s)", "Generated", "Emitted", "Dropped", "Residual"],
              ([r["repetition"], f"{(r['counter_post_low_ns']-r['counter_pre_high_ns'])/NS:.6f}",
                f"{(r['counter_post_high_ns']-r['counter_pre_low_ns'])/NS:.6f}",
                *(r["hold_"+k] for k in COUNTERS)] for r in e4)),
        "## Reproducible records",
        "[Deployments](deployments.csv) include archive hashes, profile observations, issuer checks and full-trial counters. "
        "[Requested names and UIDs](uids.csv) give the activation stages and separate E4 classifications. "
        "[Signed revisions](e4_reports.csv) include event-specific signing bounds and rejected checks. "
        "[Clock probes](clocks.csv) retain offset bounds on each boot. [Group estimates](estimates.csv) identify each "
        "contributing deployment. Raw container lifetimes are in the worker hold journals of the corresponding archives.",
    ]
    return "\n\n".join(parts)+"\n"


def write_csv(path, rows):
    keys = list(dict.fromkeys(k for row in rows for k in row))
    if not keys:
        keys = ["slot", "attempt", "uid", "sha256", "valid", "signed_low_ns", "signed_high_ns", "window_class"]
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=keys, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False)
                             if isinstance(v, (dict, list)) else v for k, v in row.items()})


def write_metrics(receipts, output):
    """Write all six files in an existing directory. Never replace a prior result."""
    output = Path(output)
    check(output.is_dir() and not any((output/f).exists() for f in FILES), "use a fresh output directory")
    deployments, uids, reports, clocks = reconcile(list(receipts))
    summary = estimates(deployments)
    markdown = tables(deployments, summary)
    for filename, rows in zip(FILES[:5], (deployments, uids, reports, clocks, summary)):
        write_csv(output / filename, rows)
    with (output / FILES[-1]).open("x", encoding="utf-8", newline="") as f:
        f.write(markdown)
    return dict(deployments=len(deployments), e1_deployments=20, e4_deployments=5,
                requested=len(uids), created=sum(row["uid"] is not None for row in uids),
                e4_signed_reports=len(reports), e4_rejected_reports=sum(not row["valid"] for row in reports),
                e4_full_execution=sum(r.get("running_40s") == 100 for r in deployments),
                e4_full_joint=sum(r.get("joint_40s") == 100 for r in deployments))
