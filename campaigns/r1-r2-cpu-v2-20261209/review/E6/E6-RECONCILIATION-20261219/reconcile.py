"""Cross-check only released E6 accounting tables. No experiment or cluster access."""
import csv
import io
import json
from pathlib import Path
import subprocess
import sys

REVISION = "740b8fb41c3dd2cb60be382b7b72a8b61bc18168"
ROOT = Path(__file__).resolve().parent
CAMPAIGN = "campaigns/r1-r2-cpu-v2-20261209"
STUDY = "E6-R2-20261217-A"
REPORT = "experiments/E6/"+STUDY+"/report/"
REVIEW = "review/E6/E6-REVIEW-20261217-A/results/summary.json"


def published(name):
    return subprocess.check_output(
        ["git","show",REVISION+":"+CAMPAIGN+"/"+name],cwd=ROOT).decode("utf-8")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def reconcile():
    study=json.loads(published(REPORT+"results.json"))
    review=json.loads(published(REVIEW))
    apps=list(csv.DictReader(io.StringIO(published(REPORT+"apps.csv"))))
    check(study["series"]==review["series"]==STUDY and review["problems"]==[], "review")
    slots={r["slot"]:r for r in review["slots"]}
    attempts={r["slot"]:r for r in study["tries"]}
    check(len(slots)==len(review["slots"])==len(apps)==len(attempts)==len(study["tries"])
          ==study["positions"]==study["evaluable"]==5, "five complete positions")
    check(set(slots)==set(attempts)=={r["slot"] for r in apps} and len({r["app"] for r in apps})==5,
          "application inventory")
    counts={k:0 for k in study["totals"]}
    controls={k:0 for k in study["controls"]}
    for app in apps:
        slot=app["slot"]
        row=slots[slot]
        trial=attempts[slot]
        cases=json.loads(app["forbidden"])
        positive=json.loads(app["controls"])
        check(row["app"]==app["app"] and row["class"]==trial["class"]=="evaluable" and
              trial["attempt"]==1 and trial["reason"]=="complete", "eligibility")
        check(row["forbidden"]==cases and row["discordances"]==int(app["discordances"])==0, "review counts")
        check(cases["attempted"]==13==cases["refused_before_effect"]+cases["forbidden_effect"]
              and cases["witness_failed"]==cases["inapplicable"]==0, "outcome partition")
        check(positive["refused"]==positive["witness_failed"]==0, "control outcomes")
        for key in counts:
            counts[key]+=cases[key]
        for key in controls:
            controls[key]+=positive[key]
    check(counts==study["totals"] and controls==study["controls"] and study["discordances"]==0,
          "published totals")
    check(study["predictions_met"]+study["predictions_missed"]==counts["attempted"],"prediction denominator")
    return dict(series=STUDY,revision=REVISION,applications=len(apps),evaluable_positions=study["evaluable"],
                outcomes=counts,controls=controls,discordances=study["discordances"],
                predictions_matched=study["predictions_met"],review_problems=len(review["problems"]))


if __name__=="__main__":
    result=json.dumps(reconcile(),indent=2,sort_keys=True)+"\n"
    if sys.argv[1:]==["--verify"]:
        check(result.encode()==(ROOT/"counts.json").read_bytes(),"saved summary")
        print("E6 aggregate counts verified")
    elif not sys.argv[1:]:
        print(result,end="")
    else:
        raise SystemExit("use --verify or no arguments")
