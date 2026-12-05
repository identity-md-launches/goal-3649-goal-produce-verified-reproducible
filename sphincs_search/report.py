#!/usr/bin/env python3
"""Replay calibration, tests and canonical search and write the item result."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import runpy
import shlex
import subprocess
import sys
from pathlib import Path

from search import HERE, THRESHOLDS


ROOT = HERE.parent
SEARCH = "sphincs_search/search.py"
GRID = "sphincs_search/canonical.json"
EXAMPLE = "sphincs_search/example.json"
OUTPUT = "artifacts/goal/batches/e02-canonical-search/items/engine/result.json"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, commands, json_result=True):
    done = subprocess.run([sys.executable, "-B", *args], cwd=ROOT, text=True, capture_output=True)
    entry = {"command":shlex.join(["python3", "-B", *args]), "exit_code":done.returncode}
    commands.append(entry)
    if done.returncode:
        entry["failure"] = (done.stderr or done.stdout)[-4000:]
        return None
    if not json_result:
        entry["reported"] = done.stderr.strip()
        return True
    return json.loads(done.stdout)


def compare_pmf(path, pin, evaluations):
    if digest(path) != pin["sha256"]:
        raise ValueError("pinned octopus_pmf.py SHA-256 mismatch")
    cost_table = runpy.run_path(str(path))["interleave_cost_table"]
    comparisons = []
    seen = set()
    for v in evaluations:
        if v is None or v["parameters"]["scheme"] != "W+C_P+FP":
            continue
        p = v["parameters"]
        k, a, m = p["k"], p["a"], p["mmax"]
        key = (k,a,m)
        if key in seen:
            continue
        seen.add(key)
        exact = v["components"]["octopus_attempts"]
        pinned = math.ceil(2.0 ** dict(cost_table(k << a, k))[m])
        comparisons.append({"k":k,"a":a,"mmax":m,"exact_attempts":exact,
                            "pinned_rounded_attempts":pinned,"match":exact == pinned})
    return comparisons


def summary(result):
    return {key:result[key] for key in ("partition","counts","rejected_by_gate_nonexclusive",
                                        "error_details")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pmf", required=True, help="Local copy of pinned octopus_pmf.py")
    parser.add_argument("--output", default=OUTPUT)
    args = parser.parse_args()
    commands = []
    baseline = run([SEARCH, "selftest"], commands)
    tests = run(["sphincs_search/tests.py"], commands, json_result=False)
    example = run([SEARCH, "evaluate", "--input", EXAMPLE], commands)
    full = run([SEARCH, "search", "--input", GRID], commands)
    shards = [
        run([SEARCH, "search", "--input", GRID, "--partition-count", "2",
             "--partition-index", str(i)], commands)
        for i in range(2)
    ]
    provenance = json.loads((HERE / "provenance.json").read_text())
    sources = provenance["mathematical_sources"]
    gates = {**(baseline["gates"] if baseline else {"baselines":"fail","model":"fail"}),
             "search":"fail"}
    shard_checks = {}
    if full and all(shards):
        shard_checks = {
            "sum_counts":all(
                all(shard["counts"][key] == value for shard in shards) if key == "enumerated"
                else sum(shard["counts"][key] for shard in shards) == value
                for key,value in full["counts"].items()),
            "sum_rejected_by_gate":all(
                sum(shard["rejected_by_gate_nonexclusive"][key] for shard in shards) == value
                for key,value in full["rejected_by_gate_nonexclusive"].items()),
            "assigned_rows_accounted_for":all(
                row["counts"]["partition_assigned"] == sum(row["counts"][key] for key in (
                    "pruned_signer_lower_bound","pruned_invalid_domain","errors","evaluated"))
                and row["counts"]["evaluated"] == sum(row["counts"][key] for key in (
                    "accepted","rejected_box","unresolved"))
                for row in [full, *shards]),
            "minima":all(
                shard["minima"][str(q)] == full["minima"][str(q)]
                and shard["pors_minima"][str(q)] == full["pors_minima"][str(q)]
                and all(v is None for v in shard["minima"][str(other)].values())
                for q, other, shard in zip(THRESHOLDS, reversed(THRESHOLDS), shards)),
        }
        if full["partition"]["whole_manifest_complete"] and all(
            shard["partition"]["complete"] for shard in shards
        ) and all(shard_checks.values()):
            gates["search"] = "pass"
    pmf = []
    pmf_error = None
    if full and baseline:
        finalists = [row["computed"] for row in baseline["baselines"]]
        for q, m in full["minima"].items():
            finalists.extend((m["bytes"], m["gas"], m["closest"] and m["closest"]["evaluation"]))
            finalists.extend(full["pors_minima"][q].values())
        try:
            pin = next(s for s in sources if s["name"] == "octopus_pmf.py")
            pmf = compare_pmf(Path(args.pmf), pin, finalists)
        except (ValueError, KeyError, OSError) as exc:
            pmf_error = str(exc)
    if not (tests and baseline and example == baseline["track_only_example"]
            and pmf and all(entry["match"] for entry in pmf)):
        gates["model"] = "fail"

    files = sorted(str(path.relative_to(ROOT)) for path in HERE.iterdir() if path.is_file())
    changed = [
        "CanonicalWitness.lean","README.md","RecordWitness.lean","bounded.json",
        "canonical.json","model.py","report.py","search.py","smoke.json","tests.py",
    ]
    result = {
        "item":"engine",
        "gates":gates,
        "files":[*files,args.output],
        "changed":[f"sphincs_search/{name}" for name in changed] + [args.output],
        "commands":commands,
        "report_command":shlex.join(["python3","-B","sphincs_search/report.py",*sys.argv[1:]]),
        "manifest":{"path":GRID,"sha256":digest(ROOT / GRID),
                    "order":"Case order, then field order in search.py. q_s varies fastest."},
        "local_sha256":{path:digest(ROOT / path) for path in files},
        "mathematical_sources":sources,
        "computed_calibration":baseline,
        "pinned_pmf_rounding":{"comparisons":pmf,"error":pmf_error},
        "shard_checks":shard_checks,
        "search":{**summary(full),"minima":full["minima"],"thresholds":full["thresholds"],
                  "q_verdicts":full["q_verdicts"],"verdict":full["verdict"],
                  "shards":[summary(shard) if shard else None for shard in shards]} if full else None,
        "track_only":{"evaluation":example,"lean":"sphincs_search/RecordWitness.lean"},
        "primary_lean":{"path":"sphincs_search/CanonicalWitness.lean","status":"draft, unchecked"},
        "scope":"Strict comparisons with the fixed task thresholds on the supplied grid.",
    }
    out = ROOT / args.output
    data = json.dumps(result, sort_keys=True, separators=(",",":")) + "\n"
    if len(data.encode()) > 48_000:
        raise ValueError("result exceeds 48,000 bytes")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(data, encoding="utf-8")
    print(json.dumps({"path":args.output,"bytes":len(data.encode()),"gates":gates}))
    return int(any(gate != "pass" for gate in gates.values()))


if __name__ == "__main__":
    raise SystemExit(main())
