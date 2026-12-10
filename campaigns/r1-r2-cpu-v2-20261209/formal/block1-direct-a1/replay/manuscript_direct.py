#!/usr/bin/env python3
"""Build a manuscript table from a complete or partial direct-repetition replay."""
import argparse
import csv
from collections import Counter
import json
from pathlib import Path

TOOLS = {"runtimeguard":"RuntimeGuard", "tetragon":"Tetragon"}
OPS = {"exec":"Exec", "file":"File open", "network":"TCP/IPv4"}
CELLS = [("before","permit"), ("after","permit"), ("after","deny")]


def truth(value):
    return {"True":True,"False":False}[value]


def counts(rows):
    if not rows:
        return {k:None for k in ("success","eperm","other_failure","effect","matched","mismatch")}
    success = sum(truth(r["syscall_success"]) for r in rows)
    # Linux g1-runner records syscall.EPERM.Error(), rather than the symbolic name.
    eperm = sum(not truth(r["syscall_success"]) and r["errno"] == "operation not permitted" for r in rows)
    matched = sum(truth(r["matched"]) for r in rows)
    return dict(success=success,eperm=eperm,other_failure=len(rows)-success-eperm,
                effect=sum(truth(r["effect_observed"]) for r in rows),matched=matched,mismatch=len(rows)-matched)


def report(analysis, output):
    summary = json.loads((analysis/"summary.json").read_text())
    output.mkdir(exist_ok=False)
    result=write_table(analysis,output,summary,'')
    retry=summary.get('retry',{})
    if retry.get('assigned_once'):
        trial=retry.get('trial') or {'trial':'trial-06','arms':{t:{'attempts_replayed':None} for t in TOOLS},'paired_functional_complete':False}
        signed=(trial['paired_functional_complete'] and trial['arms']['runtimeguard'].get('complete_bound_valid_proof_coverage',False))
        extra=dict(kind='supplementary pair-6 attempt',trials=[trial],planned_pairs=1,paired_functional_complete=int(trial['paired_functional_complete']),
                   pairs_with_complete_function_and_proofs=int(signed))
        write_table(analysis,output,extra,'retry-')
    return result


def write_table(analysis,output,summary,prefix):
    source = analysis/(prefix+"attempts.csv")
    attempts = list(csv.DictReader(source.open())) if source.exists() else []
    partial_file=analysis/(prefix+'partial-endpoints.csv')
    partial=list(csv.DictReader(partial_file.open())) if partial_file.exists() else []
    trials = {t["trial"]:t for t in summary["trials"]}
    eligible = {t for t,v in trials.items() if v["paired_functional_complete"]}
    planned = summary["planned_pairs"]
    if len(trials) != planned or len(eligible) != summary["paired_functional_complete"]:
        raise ValueError("Pair count disagrees with analysis input")
    captured = Counter((r["trial"],r["tool"]) for r in attempts)
    for trial, pair in trials.items():
        for tool, arm in pair["arms"].items():
            if captured[trial,tool] != (arm["attempts_replayed"] or 0):
                raise ValueError(f"{trial} {tool}: missing or extra reconstructed attempts")
    if any(t not in trials or tool not in TOOLS for t, tool in captured):
        raise ValueError("Unrecognized trial or condition in attempts")
    table=[]
    latex=[]
    for tool, name in TOOLS.items():
        for phase, permission in CELLS:
            for op, label in OPS.items():
                observations = [r for r in attempts if r["tool"]==tool and r["phase"]==phase
                                and truth(r["expected_permit"])==(permission=="permit") and r["operation"]==op]
                main = [r for r in observations if r["trial"] in eligible]
                per_pair = 8 if phase=="before" else 4
                if len(main) != len(eligible)*per_pair:
                    raise ValueError(f"{name} {phase} {op}: inconsistent paired denominator")
                main_counts = counts(main)
                other = [r for r in observations if r["trial"] not in eligible]
                slots=[r for r in partial if r['tool']==tool and r['phase']==phase and truth(r['expected_permit'])==(permission=='permit') and r['operation']==op]
                table.append(dict(partial_arm_planned_slots=len(slots),partial_arm_returns_recorded=sum(truth(r['raw_return_recorded']) for r in slots),
                                  partial_arm_local_effects_available=sum(bool(r['local_effect_matches']) for r in slots),tool=name,phase=phase,expected=permission,operation=op,
                                  planned_pairs=planned,interpretable_pairs=len(eligible),
                                  pairs_outside_primary=planned-len(eligible),attempts_planned=planned*per_pair,
                                  attempts_in_primary=len(main),**main_counts,attempts_outside_primary=len(other),
                                  **{"other_arm_"+key:value for key,value in counts(other).items()}))
                numbers = [len(main),main_counts["success"],main_counts["eperm"],main_counts["other_failure"],
                           main_counts["effect"],main_counts["matched"]]
                latex.append(" & ".join([name,phase.capitalize(),label,permission.capitalize(),
                                         *["--" if x is None else str(x) for x in numbers]])+r" \\")
    pilot = summary["kind"]=="historical pilot replay"
    title = "Historical pilot of direct permissions" if pilot else "Direct permissions under the amended protocol"
    if prefix:
        title="Supplementary attempt at pair 6"
    cap = (f"{title}. The table covers {len(eligible)} of {planned} planned pairs. "
           f"{summary['pairs_with_complete_function_and_proofs']} pairs had complete functional and signed-proof coverage. "
           "Each pair used four concurrent-role fixtures per tool, one per role on each worker. "
           "Before activation both targets were permitted. After activation each role had one permitted target and one restricted target per operation. "
           "Success counts successful syscall returns. EPERM and Other count failed returns by cause. "
           "Effect counts the independent exec marker, file read or TCP marker. Match counts observations meeting the expected return and effect. "
           "Dashes indicate missing measurements. Counts within a pair share the same repetition.")
    if "frozen_replay_paired_functional_complete" in summary:
        cap += (f" The frozen analyzer classified {summary['frozen_replay_paired_functional_complete']} pairs as complete using the final saved flags. "
                "Pair 1 retained its interrupted RuntimeGuard status after the measurements and qualified for endpoint analysis on post-run review.")
    if summary.get("conditions_closed_after_recovery"):
        cap += " Pair 2 retained the initial open RuntimeGuard record and closed after verified recovery without repeating its workload."
    if summary.get('original_pair6_partial'):
        part=summary['original_pair6_partial']
        cap += (f" Primary pair 6 retained {part['raw_returns']}/48 RuntimeGuard returns and lacked final TCP receiver journals. "
                f"The {part['local_effect_observations']} available local effect records are tabulated separately from primary counts.")
    if prefix:
        cap += " This single repeat has a separate denominator and does not replace the first attempt at pair 6."
    lines = [r"\begin{table*}[tb]",r"\centering",r"\footnotesize",r"\begin{tabular}{llllrrrrrr}",r"\hline",
             r"Tool & Phase & Operation & Expected & Attempts & Success & EPERM & Other & Effect & Match \\",r"\hline",
             *latex,r"\hline",r"\end{tabular}",r"\caption{"+cap+"}",r"\label{tab:runtimeguard-direct"+("-pilot" if pilot else "-retry" if prefix else "")+"}",
             r"\end{table*}"]
    (output/(prefix+"direct-table.tex")).write_text("\n".join(lines)+"\n")
    (output/(prefix+"caption.txt")).write_text(cap+"\n")
    with (output/(prefix+"direct-table.csv")).open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=table[0],lineterminator="\n")
        writer.writeheader()
        writer.writerows(table)
    return table


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path,help="New output directory")
    args=parser.parse_args()
    report(args.analysis,args.out)
