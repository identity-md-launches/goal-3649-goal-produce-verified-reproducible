#!/usr/bin/env python3
"""Offline SPHINCS- study evaluator, calibration gate and bounded search."""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from fractions import Fraction
from pathlib import Path

from model import evaluate, gas, wots_words, security_interval, chain_length_audit, within_limits, SIGNING_LIMIT, ceildiv


HERE = Path(__file__).resolve().parent
FIELDS = ("scheme","n","h","d","k","a","z","w","l","S_wn","mmax","q_s")
THRESHOLDS = {65536: {"bytes":2920,"gas":148750},
              1048576: {"bytes":3096,"gas":160228}}


def load_json(path: str):
    if path == "-":
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def dump(obj, path: str | None):
    data = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    if path:
        Path(path).write_text(data, encoding="utf-8")
    else:
        sys.stdout.write(data)


def selftest():
    fixtures = load_json(str(HERE / "baselines.json"))
    cases = []
    failures = []
    for row in fixtures["cases"]:
        try:
            found = evaluate(row["parameters"])
            costs = {
                "tuple":found["tuple"] == row["tuple"],
                "study_verifier_hashes":found["components"]["study_verifier_hashes"] == row["study_verifier_hashes"],
                "components":all(found["components"][key] == value for key,value in row["components"].items()),
                "wots_words":found["components"]["wots_words"] == row["wots_words"],
                "octopus_favorable_subsets":found["components"]["octopus_favorable_subsets"] == row["octopus_favorable_subsets"],
                "octopus_attempts":found["components"]["octopus_attempts"] == row["octopus_attempts"],
                "derived_m":found["parameters"]["mmax"] == row["parameters"].get("mmax"),
            }
            admission = {
                "literal_predicate":found["security"]["literal"]["verdict"] == (
                    "fail" if row["parameters"]["scheme"] == "W+C_F+C" else "pass"),
                "track_predicate":found["security"]["track"] is None or found["security"]["track"]["verdict"] == "pass",
                "caps":found["caps"]["signing"] and found["caps"]["verifier"],
                "primary_admission":found["within_box"] == (row["parameters"]["scheme"] != "W+C_F+C")
            }
            for name, passed in {**costs, **admission}.items():
                if not passed:
                    failures.append(f"{row['id']}: {name}")
            cases.append({"id":row["id"],"cost_checks":costs,"admission_checks":admission,"computed":found})
        except Exception as exc:
            failures.append(f"{row['id']}: {type(exc).__name__}: {exc}")
    example = evaluate(load_json(str(HERE / "example.json")))
    model_checks = {
        "track_only_example":not example["within_box"] and example["security"]["literal"]["verdict"] == "fail"
            and example["security"]["track"]["verdict"] == "pass",
        "inclusive_caps":within_limits(10_000_000,450),
        "signing_over_cap":not within_limits(10_000_001,450),
        "verifier_over_cap":not within_limits(10_000_000,451),
        "ceil_exact_and_partial":ceildiv(16,4) == 4 and ceildiv(17,4) == 5,
        "wots_exact_small": wots_words(2, 4, 2) == 6,
        "wots_zero_outside": wots_words(4, 3, 10) == 0,
        "gas_execution": gas(2920,369) == 154499,
        "gas_floor": gas(4000,0) == 160000,
        "gas_half_even_down": gas(0,230) == 80784,
        "gas_half_even_up": gas(0,480) == 129336,
        "fors_c_height12_rejected": security_interval(65536,12,10,16,"W+C_F+C",16)["verdict"] == "fail",
        "plain_fors_height13_rejected": security_interval(65536,13,10,16,"W+C",0)["verdict"] == "fail",
        "radix8_floor_ceil": (chain_length_audit(8)["floor_chains"],chain_length_audit(8)["ceil_chains"]) == (42,43),
        "radix16_exact_length": (chain_length_audit(16)["floor_chains"],chain_length_audit(16)["ceil_chains"]) == (32,32),
    }
    for name, passed in model_checks.items():
        if not passed:
            failures.append(f"model: {name}")
    baseline_pass = len(cases)==len(fixtures["cases"]) and all(all(c["cost_checks"].values()) for c in cases)
    return {"gates":{"baselines":"pass" if baseline_pass else "fail",
                     "model":"pass" if baseline_pass and not failures else "fail"},
            "model_checks":model_checks,
            "chain_audits":[chain_length_audit(w) for w in (4,8,16)],
            "baselines":cases,"track_only_example":example,"failures":failures,
            "discrepancies":["PR #132 ledger has 316 verifier hashes; pinned costs.sage gives 315. This tool adds the ledger's one hash for the reported tuple and gas.",
                             "PR #134's body reports gas from the study's different calibrated execution proxy. This tool uses the task's exact decimal B/H gas formula."],
            "limitations":["Predicate is the study's conditional classical occupancy model, not end-to-end cryptographic security.",
                           "PORS thresholds and grinding work use exact Octopus counts in the pinned gas-weighted chooser."]}


def options(value):
    if isinstance(value, dict):
        if set(value) != {"start","stop","step"}:
            raise ValueError("range must have start, stop, step")
        a,b,s = value["start"],value["stop"],value["step"]
        if any(type(x) is not int for x in (a,b,s)) or s <= 0 or b < a:
            raise ValueError("invalid range")
        return list(range(a,b+1,s))
    return value if isinstance(value,list) else [value]


def enumerate_manifest(manifest):
    if manifest.get("schema") != 1 or not isinstance(manifest.get("cases"),list):
        raise ValueError("manifest requires schema 1 and cases array")
    for case in manifest["cases"]:
        if not isinstance(case,dict) or any(x not in FIELDS for x in case):
            raise ValueError("unknown candidate field")
        keys = [x for x in FIELDS if x in case]
        values = [options(case[x]) for x in keys]
        if any(not v for v in values):
            raise ValueError("empty candidate list")
        for combination in itertools.product(*values):
            yield dict(zip(keys,combination))


def cheap_prune(p):
    try:
        h,d,w,l = (p[x] for x in ("h","d","w","l"))
        if not all(type(v) is int for v in (h,d,w,l)) or h < 1 or d < 1 or h%d or w < 2 or l < 1:
            return "invalid_domain"
        if d*((1 << (h//d))*(l*w+2)-1) > SIGNING_LIMIT:
            return "signer_lower_bound"
    except (KeyError,OverflowError,ValueError):
        return "invalid_domain"
    return None


def search(manifest, partition_index=0, partition_count=1):
    if partition_count < 1 or not 0 <= partition_index < partition_count:
        raise ValueError("invalid partition")
    counts = {"enumerated":0,"partition_assigned":0,"evaluated":0,
              "pruned_signer_lower_bound":0,"pruned_invalid_domain":0,
              "rejected_box":0,"unresolved":0,"errors":0,"accepted":0}
    minima = {str(q):{"bytes":None,"gas":None,"closest":None} for q in THRESHOLDS}
    error_details = []
    pors_minima = {str(q):{"bytes":None,"gas":None} for q in THRESHOLDS}
    rejected_by_gate = {"predicate":0,"signing":0,"verifier":0}
    for idx,p in enumerate(enumerate_manifest(manifest)):
        counts["enumerated"] += 1
        if idx % partition_count != partition_index:
            continue
        counts["partition_assigned"] += 1
        prune = cheap_prune(p)
        if prune:
            counts["pruned_"+prune] += 1
            continue
        try:
            v = evaluate(p)
        except ValueError as exc:
            counts["pruned_invalid_domain"] += 1
            if len(error_details) < 10:
                error_details.append({"index":idx,"reason":str(exc)})
            continue
        except Exception as exc:
            counts["errors"] += 1
            if len(error_details) < 10:
                error_details.append({"index":idx,"reason":f"{type(exc).__name__}: {exc}"})
            continue
        counts["evaluated"] += 1
        if v["security"]["verdict"] == "unresolved":
            counts["unresolved"] += 1
            continue
        if not v["within_box"]:
            counts["rejected_box"] += 1
            for key, passed in v["caps"].items():
                rejected_by_gate[key] += int(not passed)
            continue
        counts["accepted"] += 1
        q = str(v["tuple"][4])
        if q not in minima:
            minima[q] = {"bytes":None,"gas":None,"closest":None}
        m = minima[q]
        for key,metric in (("bytes",0),("gas",2)):
            old = m[key]
            if old is None or (v["tuple"][metric],v["tuple"]) < (old["tuple"][metric],old["tuple"]):
                m[key] = v
        if p["scheme"] == "W+C_P+FP" and q in pors_minima:
            for key,metric in (("bytes",0),("gas",2)):
                old = pors_minima[q][key]
                if old is None or (v["tuple"][metric],v["tuple"]) < (old["tuple"][metric],old["tuple"]):
                    pors_minima[q][key] = v
        threshold = THRESHOLDS.get(v["tuple"][4])
        if threshold:
            gap = min(Fraction(v["tuple"][0]-threshold["bytes"],threshold["bytes"]),
                      Fraction(v["tuple"][2]-threshold["gas"],threshold["gas"]))
            old = m["closest"]
            if old is None or (gap,v["tuple"][2],v["tuple"][0],v["tuple"]) < (
                Fraction(old["relative_gap"]["numerator"],old["relative_gap"]["denominator"]),
                old["evaluation"]["tuple"][2],old["evaluation"]["tuple"][0],old["evaluation"]["tuple"]):
                m["closest"] = {"relative_gap":{"numerator":gap.numerator,"denominator":gap.denominator},
                                "evaluation":v}
    improvements = {}
    for q, m in minima.items():
        th = THRESHOLDS.get(int(q))
        improvements[q] = bool(th and ((m["bytes"] and m["bytes"]["tuple"][0] < th["bytes"])
                                        or (m["gas"] and m["gas"]["tuple"][2] < th["gas"])))
    complete = not any(counts[key] for key in ("unresolved","errors","pruned_invalid_domain"))
    q_verdicts = {q:("INCOMPLETE" if not complete or partition_count != 1 else
                     "NEW RECORD" if better else "NO IMPROVEMENT")
                  for q,better in improvements.items()}
    return {"manifest":manifest,"partition":{"index":partition_index,"count":partition_count,
                                                "complete":complete,"whole_manifest_complete":complete and partition_count==1},
            "counts":counts,"rejected_by_gate_nonexclusive":rejected_by_gate,
            "minima":minima,"pors_minima":pors_minima,"thresholds":THRESHOLDS,
            "improvements":improvements,"q_verdicts":q_verdicts,"error_details":error_details,
            "verdict":"INCOMPLETE" if not complete or partition_count != 1 else
                      "NEW RECORD" if any(improvements.values()) else "NO IMPROVEMENT"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("selftest")
    ev = sub.add_parser("evaluate")
    ev.add_argument("--input", required=True, help="JSON parameter object, or - for stdin")
    ev.add_argument("--output")
    sr = sub.add_parser("search")
    sr.add_argument("--input", required=True, help="JSON manifest, or - for stdin")
    sr.add_argument("--output")
    sr.add_argument("--partition-index",type=int,default=0)
    sr.add_argument("--partition-count",type=int,default=1)
    args = parser.parse_args()
    try:
        if args.command == "selftest":
            result = selftest()
            dump(result,None)
            if "fail" in result["gates"].values():
                return 1
        elif args.command == "evaluate":
            dump(evaluate(load_json(args.input)),args.output)
        else:
            dump(search(load_json(args.input),args.partition_index,args.partition_count),args.output)
    except (ValueError,KeyError,TypeError) as exc:
        print(f"{type(exc).__name__}: {exc}",file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
