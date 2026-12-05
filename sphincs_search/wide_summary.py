#!/usr/bin/env python3
"""Gated, offline reduction of the bounded wide SPHINCS- study search.

No network, Sage, or third-party Python packages are used. This characterizes
the supplied conditional classical occupancy/cost model, not a cryptographic
reduction or an optimum outside the stated grid. Saved evidence is hash-pinned;
--replay all independently reruns every manifest, sequentially. The default
replays pors-g1, including its unusually nested saved payload.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import shlex
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

try:
    import model
    import search
except (ImportError, SyntaxError) as exc:
    print(json.dumps({"status": "fail", "gates": {"model": "fail"},
                      "failures": [f"numerical source unavailable: {exc}"]}))
    raise SystemExit(1)

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "sphincs_search"
TRUNK = "4a2c0aa27222e012dbcee050ba60193f80412877"
Q = (65536, 1048576)
RADICES = (*range(3, 25), 27, 31, 35, 41)
GROUPS = {"exact": (4, 16), "g1": (3, 5, 6, 7), "g2": (8, 9, 10, 11),
          "g3": (12, 13, 14), "g4": (15, 17, 18), "g5": (19, 20, 21),
          "g6": (22, 23, 24), "g7": (27, 31), "g8": (35, 41)}
SHARDS = tuple(f"{family}-{group}" for family in ("fc", "pors") for group in GROUPS)
THRESHOLDS = {str(q): search.THRESHOLDS[q] for q in Q}
RAW_FIELDS = ("counts", "error_details", "improvements", "minima", "partition",
              "pors_minima", "q_verdicts", "rejected_by_gate_nonexclusive",
              "thresholds", "verdict")
COUNT_FIELDS = ("enumerated", "partition_assigned", "evaluated",
                "pruned_signer_lower_bound", "pruned_invalid_domain",
                "rejected_box", "unresolved", "errors", "accepted")
CANONICAL_SHA256 = "f56099c793434f02a73dd0d76eaef0a15001f41f3785abe1201761700dfd9381"
BASELINES = {
    "pr134-pors-q16": [2920, 369, 154499, 9352009, 65536],
    "pr132-fors-c-q16": [3204, 316, 148750, 6170357, 65536],
    "pr134-pors-q20": [3096, 384, 160228, 9470293, 1048576],
}
# Byte identities of the numerical inputs on the requested merged trunk.
# This index is deliberately in source, not learned from the files being checked.
INPUT_SHA256 = {
    "sphincs_search/baselines.json": "a5ec763c950c6d37c436c1c80170f098eb37851c668088ee3980deffc487991e",
    "sphincs_search/canonical.json": "75e7c07cd532999a5e31c2d4be0f584b29bc7d142fbbe593b698a0ca2456db95",
    "sphincs_search/example.json": "8186ac8387c864e54975faffd67123899c36f99c8c31f9c9b997b79ed543afaa",
    "sphincs_search/model.py": "ce7ae998749300b0a4d6ad1011011b5944d360ee183dc844a9e89ae7e8a6998a",
    "sphincs_search/provenance.json": "59291df3e1e9445a831119c7c9072cf7145349c3f9a25c9fa92e45087de8f964",
    "sphincs_search/search.py": "e6489e9b69f2f215b8a6490bbb8fba53db8e24d82f37c09d65dd71f68fa1b4ec",
    "sphincs_search/tests.py": "d2f22ebe88634318bdbeb086ca08d59130a82757e90a3f676f185cd24d00c3c9",
    "sphincs_search/wide/fc-exact.json": "4b4dd1d0de34626a2b849f255afcfdccde7c66f2fc64b0d928edee8e963f6c6e",
    "sphincs_search/wide/fc-exact.result.json": "78448fb1f28dec1c6aae00b35cc96b4bfc85e2393f743f8ebf9205da8dd6ed0a",
    "sphincs_search/wide/fc-g1.json": "1618de3749808859d17ac634224f6f35edb179ad0d93eafe561dbc47eebab8ed",
    "sphincs_search/wide/fc-g1.result.json": "c006a0d8b2ca74723a00cb0fc502d5230716be4be368d065e2874982f457be41",
    "sphincs_search/wide/fc-g2.json": "87ead2813372c49c0c2ac0da295254eb4f82505e91913b05b5ddacab02ead9e2",
    "sphincs_search/wide/fc-g2.result.json": "15698ae35b986c7ff43ceae04cca1fae127553d2a0ceecf20c889235030ee744",
    "sphincs_search/wide/fc-g3.json": "745f7a588ae3128fdc2b398dd143ecde670720143b31e233ff53ce3cd7ea75af",
    "sphincs_search/wide/fc-g3.result.json": "432bb24fb0274df546156ec72f7769a23d5818f8cb8732d6c801ad02a6ee7904",
    "sphincs_search/wide/fc-g4.json": "4bb79eca4de7c1527589d3b820bcf9f128cadd8389f4f90c9f09e883535f943a",
    "sphincs_search/wide/fc-g4.result.json": "74da6b56ad7768b1adbacd0c2383910bc3b7ed0025d8cbf58cb5977855a24243",
    "sphincs_search/wide/fc-g5.json": "0d8123579b8a935c597ae52065197b1d315941a29674af1c45072b213241a385",
    "sphincs_search/wide/fc-g5.result.json": "58641f342db9bc358d6e6e86ea9aa815906eb4d7eebe5f9804a9273474f5616b",
    "sphincs_search/wide/fc-g6.json": "f97ac4494b7b62501fa1f3c9e8af8187213f0c5bf69fa27c6da70fd5cc2230ab",
    "sphincs_search/wide/fc-g6.result.json": "569f1aa92d066d1e1f63cef9666115184ec1cf21d0977f6e2675c81d9b82156c",
    "sphincs_search/wide/fc-g7.json": "5df6ab8f8a33442c424fc3661c3269a69d2168340540b880e507898e6a80216c",
    "sphincs_search/wide/fc-g7.result.json": "397f52601808b6b834ac613063b90c6146098cf3d29656f6885cafcf319bb5cb",
    "sphincs_search/wide/fc-g8.json": "cf7648641540a9cc6ba2a5b7ce956e5e6f3337e83f5799d4bf69768d259a321a",
    "sphincs_search/wide/fc-g8.result.json": "98a9bc78fe0c90691b80bb71e839b5ce61ddc8470dd5e38500330f4a446e92bc",
    "sphincs_search/wide/pors-exact.json": "b348b218421ea481bda1c15f57bb9f10c46dad0fa7690030c9a602a3bb118f2a",
    "sphincs_search/wide/pors-exact.result.json": "96be28f98c90ff3533d37762facff33f8d1437a147032849a3acd66ee28c1d5a",
    "sphincs_search/wide/pors-g1.json": "6921fe983d078927ea9eaab0a602f562a44c2a47bcf6f76d6888508fe9526370",
    "sphincs_search/wide/pors-g1.result.json": "c3853f89d76d714eb5a286e2a012838754b69ec74d6b6deade4e63d7e6363d0d",
    "sphincs_search/wide/pors-g2.json": "a2f40b2f8a6f33544fccf12d4e9e1d5919f7338d4c1bce7bd7c450f033f90693",
    "sphincs_search/wide/pors-g2.result.json": "017dc4b330460e71c8e8c8c43f100558411ceb36bc30130aac64fe85bea0a080",
    "sphincs_search/wide/pors-g3.json": "4f3bbf30c0f937f5d0fc30e35a5a58904f092e319e15a8d2b8ca38fe590e4324",
    "sphincs_search/wide/pors-g3.result.json": "865fe847ac4e43050a5a86d0d4c88ef3f7dc28fd7b45f232f1d968878cf2e7d8",
    "sphincs_search/wide/pors-g4.json": "37e5c316b80ba31660156c3883da9a322228da1be90a389f826bdd52bd95efcd",
    "sphincs_search/wide/pors-g4.result.json": "59e8e4b205c43f165c30b6312d8680152eea203220f12919e83a7924c56dd1cc",
    "sphincs_search/wide/pors-g5.json": "7356b92323a8e90fdf38f6c6afde1f716a14c1a653932229d15d859fd124dc28",
    "sphincs_search/wide/pors-g5.result.json": "d123e7b1cf4c23af1f56a7345df75ee8cdbeeeddde910fe481f2e4ce189cc439",
    "sphincs_search/wide/pors-g6.json": "022092f2d33a71ee9af8f74ae3b3a28e6ca82b2628108674636a3388daa0a5e7",
    "sphincs_search/wide/pors-g6.result.json": "5d056c9629110e7e3fad8697573355f43c45c1a2e813d8daf85c731ca12dfd85",
    "sphincs_search/wide/pors-g7.json": "f82666205340f587816c45f6b2a1f644c82b75be964b42670a9a38b89bb9c135",
    "sphincs_search/wide/pors-g7.result.json": "ea12d86a37c68596ff53a45518e466dd33514bd5c3e4fedbae534d2802c9dfff",
    "sphincs_search/wide/pors-g8.json": "bc2b9fb7d0f99ed38a8289b07838a5e2e07db139e50602fb6fb9f5f09dc98812",
    "sphincs_search/wide/pors-g8.result.json": "ecd17ce14194978a498898e378fa16e5ec71c317b38206e40986e55e2f179264"
}


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    return sha256(path.read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"{path}: duplicate JSON key {key}")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)


def raw_payload(shard, saved):
    # Do NOT use pors-g1's compact q_minima or wrapper counts as search evidence.
    payload = saved["search_output"] if shard == "pors-g1" else saved
    return {key: payload[key] for key in RAW_FIELDS}


def count_checks(payload, cardinality):
    c = payload["counts"]
    require(set(c) == set(COUNT_FIELDS), "missing/extra count field")
    require(all(type(v) is int and v >= 0 for v in c.values()), "invalid count")
    rejected = payload["rejected_by_gate_nonexclusive"]
    checks = {
        "enumerated_is_cardinality": c["enumerated"] == cardinality,
        "assigned_is_cardinality": c["partition_assigned"] == cardinality,
        "assigned_identity": c["partition_assigned"] == c["evaluated"] + c["errors"]
            + c["pruned_signer_lower_bound"] + c["pruned_invalid_domain"],
        "evaluated_identity": c["evaluated"] == c["accepted"] + c["rejected_box"] + c["unresolved"],
        "zero_errors_invalid_unresolved": all(c[k] == 0 for k in
            ("errors", "pruned_invalid_domain", "unresolved")),
        "no_error_details": payload["error_details"] == [],
        "complete_unpartitioned": payload["partition"] == {
            "index": 0, "count": 1, "complete": True, "whole_manifest_complete": True},
        "fixed_thresholds": payload["thresholds"] == THRESHOLDS,
        "nonexclusive_rejections": set(rejected) == {"predicate", "signing", "verifier"}
            and all(type(v) is int and 0 <= v <= c["rejected_box"] for v in rejected.values())
            and sum(rejected.values()) >= c["rejected_box"],
    }
    require(all(checks.values()), f"count/completeness checks failed: {checks}")
    return checks


def expected_space(radices):
    return {(scheme, h, a, w)
            for scheme, aa in (("W+C_F+C", range(11, 21)), ("W+C_P+FP", range(8, 19)))
            for h in range(10, 31) for a in aa for w in radices}


def axis(value):
    values = search.options(value)
    require(isinstance(values, list) and values, "empty/non-list axis")
    require(all(type(x) is int or isinstance(x, str) for x in values), "invalid axis type")
    require(len(values) == len(set(values)), "duplicate axis value")
    return values


def validate_manifest(shard, manifest):
    """Prove equality of rectangular slices without allocating millions of rows.

    A slice is (scheme,h,a,w) with ALL intended k,d,q,S. Each manifest case
    must contain those complete axes. Slice equality plus disjointness therefore
    proves candidate equality and disjointness, not merely equal cardinalities.
    """
    require(manifest.get("schema") == 1 and isinstance(manifest.get("cases"), list),
            "bad manifest schema")
    family, group = shard.split("-")
    scheme = "W+C_F+C" if family == "fc" else "W+C_P+FP"
    ks = list(range(6, 16 if family == "fc" else 17))
    allowed_a = range(11, 21) if family == "fc" else range(8, 19)
    keys = set(search.FIELDS) - {"mmax"}
    covered = set()
    cardinality = pruned = 0
    for ci, case in enumerate(manifest["cases"]):
        require(set(case) == keys, f"case {ci}: fields must include z and omit derived mmax")
        values = {k: axis(v) for k, v in case.items()}
        for name in ("scheme", "n", "h", "w", "l", "z"):
            require(len(values[name]) == 1, f"case {ci}: {name} must be scalar")
        h, w, l = (values[k][0] for k in ("h", "w", "l"))
        require(values["scheme"] == [scheme] and values["n"] == [16], f"case {ci}: family/n")
        require(type(h) is int and 10 <= h <= 30 and w in GROUPS[group], f"case {ci}: h/w")
        require(type(l) is int and w**(l-1) < 2**128 <= w**l, f"case {ci}: least chain count")
        ds = [d for d in range(1, 7) if h % d == 0]
        lo, hi = model.ceildiv(62*l*(w-1), 100), 86*l*(w-1)//100
        for name, wanted in (("d", ds), ("k", ks), ("q_s", list(Q)), ("S_wn", list(range(lo, hi+1)))):
            require(all(type(x) is int for x in values[name]) and sorted(values[name]) == wanted,
                    f"case {ci}: incomplete/incorrect {name} axis")
        for a in values["a"]:
            require(type(a) is int and a in allowed_a, f"case {ci}: a")
            require(values["z"] == [a if family == "fc" else 0], f"case {ci}: z")
            key = (scheme, h, a, w)
            require(key not in covered, f"case {ci}: overlapping slice {key}")
            covered.add(key)
        size = math.prod(len(v) for v in values.values())
        cardinality += size
        pruned += size // len(ds) * sum(
            d*((1 << (h//d))*(l*w+2)-1) > model.SIGNING_LIMIT for d in ds)
    wanted = {x for x in expected_space(GROUPS[group]) if x[0] == scheme}
    require(covered == wanted, f"missing/extra slices: {len(wanted-covered)}/{len(covered-wanted)}")
    return covered, cardinality, pruned


def relative_gap(evaluation):
    b, _, g, _, q = evaluation["tuple"]
    th = THRESHOLDS[str(q)]
    return min(Fraction(b-th["bytes"], th["bytes"]), Fraction(g-th["gas"], th["gas"]))


def fraction_json(value):
    return {"numerator": value.numerator, "denominator": value.denominator}


def order_key(row, metric):
    """Exactly search.py's strict comparison; equal keys keep the first row."""
    if metric == "closest":
        v = row["evaluation"]
        return (relative_gap(v), v["tuple"][2], v["tuple"][0], v["tuple"])
    return (row["tuple"][0 if metric == "bytes" else 2], row["tuple"])


def reduce_minima(payloads):
    result = {str(q): {m: None for m in ("bytes", "gas", "closest")} for q in Q}
    for shard, payload in payloads:
        for q in result:
            for metric in result[q]:
                row = payload["minima"][q][metric]
                if row is None:
                    continue
                old = result[q][metric]
                if old is None or order_key(row, metric) < order_key(old[1], metric):
                    result[q][metric] = (shard, row)
    return result


def validate_minima(payload, manifest, fresh_cache):
    """Check every stored finalist, including nonwinning shards and null rows."""
    require(set(payload["minima"]) == set(THRESHOLDS), "minima query budgets")
    require(set(payload["pors_minima"]) == set(THRESHOLDS), "PORS minima query budgets")
    checked = 0
    improvements = {}
    for q in THRESHOLDS:
        minima = payload["minima"][q]
        require(set(minima) == {"bytes", "gas", "closest"}, "minima metrics")
        require(set(payload["pors_minima"][q]) == {"bytes", "gas"}, "PORS metrics")
        require(len({x is None for x in minima.values()}) == 1, "partly empty query minima")
        all_rows = [*minima.items(), *payload["pors_minima"][q].items()]
        for metric, row in all_rows:
            if row is None:
                continue
            v = row["evaluation"] if metric == "closest" else row
            p = dict(v["parameters"])
            p.pop("mmax", None)  # independently derive m, never feed back the saved hint
            key = canonical_bytes(p)
            if key not in fresh_cache:
                fresh_cache[key] = model.evaluate(p)
            require(fresh_cache[key] == v, f"fresh evaluation differs: {p}")
            require(v["within_box"] and all(v["caps"].values()), "inadmissible finalist")
            require(str(p["q_s"]) == q, "finalist query budget")
            require(any(all(p[k] in search.options(c[k]) for k in p) for c in manifest["cases"]),
                    "finalist outside its manifest")
            if metric == "closest":
                require(row["relative_gap"] == fraction_json(relative_gap(v)), "stored relative gap differs")
            checked += 1
        is_pors = manifest["cases"][0]["scheme"] == "W+C_P+FP"
        for metric in ("bytes", "gas"):
            require(payload["pors_minima"][q][metric] == (minima[metric] if is_pors else None),
                    "PORS sub-minimum differs")
        if minima["closest"] is not None:
            # The best relative gap is attained at a byte or gas minimum. For
            # fixed B gas is monotone in H, so search.py's tie rules agree too.
            closest = min((minima["bytes"], minima["gas"]),
                          key=lambda v: (relative_gap(v), v["tuple"][2], v["tuple"][0], v["tuple"]))
            require(minima["closest"]["evaluation"] == closest, "closest is inconsistent with metric minima")
        th = THRESHOLDS[q]
        improvements[q] = bool(minima["bytes"] and (minima["bytes"]["tuple"][0] < th["bytes"]
                                                  or minima["gas"]["tuple"][2] < th["gas"]))
        require(payload["q_verdicts"][q] == ("NEW RECORD" if improvements[q] else "NO IMPROVEMENT"),
                "stored per-query verdict differs")
    require(payload["improvements"] == improvements, "stored improvement flags differ")
    require(payload["verdict"] == ("NEW RECORD" if any(improvements.values()) else "NO IMPROVEMENT"),
            "stored verdict differs")
    require(bool(payload["counts"]["accepted"]) == any(
        m["bytes"] is not None for m in payload["minima"].values()), "accepted count/null minima differ")
    return checked


def run_command(args, commands, json_output=True):
    command = [sys.executable, "-B", *args]
    entry = {"command": shlex.join(["python3", "-B", *args])}
    commands.append(entry)
    print(entry["command"], file=sys.stderr, flush=True)
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    entry["exit_code"] = done.returncode
    if done.returncode:
        entry["output"] = (done.stderr or done.stdout)[-4000:]
        raise ValueError(f"command failed ({done.returncode}): {entry['command']}")
    if json_output:
        return json.loads(done.stdout)
    # unittest's wall time varies. Preserve test count and outcome, not a timer.
    match = re.search(r"Ran (\d+) tests?", done.stderr)
    require(match is not None and done.stderr.rstrip().endswith("OK"), "missing unittest success evidence")
    entry["outcome"] = {"tests": int(match.group(1)), "result": "OK"}
    return entry["outcome"]


def ceiling_certificate(numerator, denominator, result):
    return {"numerator": numerator, "denominator": denominator, "ceiling": result,
            "positive_denominator": denominator > 0,
            "lower_strict": (result-1)*denominator < numerator,
            "upper_inclusive": numerator <= result*denominator}


def enriched_row(v):
    p, c = v["parameters"], v["components"]
    b, h, g, signing, q = v["tuple"]
    th = THRESHOLDS[str(q)]
    num = 36117580 + 194204*h
    quotient, remainder = divmod(num, 1000)
    rounded = quotient + int(remainder > 500 or (remainder == 500 and quotient % 2))
    execution, floor = 16*b+rounded, 40*b
    wg = ceiling_certificate(p["w"]**p["l"], c["wots_words"], c["wots_attempts_per_layer"])
    og = None if c["octopus_attempts"] is None else ceiling_certificate(
        c["octopus_total_subsets"], c["octopus_favorable_subsets"], c["octopus_attempts"])
    passes = {"bytes": b < th["bytes"], "gas": g < th["gas"]}
    intervals = [v["security"]["literal"]] + ([v["security"]["track"]] if v["security"]["track"] else [])
    risk_checks = all(Fraction(r["lower"]) <= Fraction(r["upper"]) <= Fraction(1, 2**128)
                      and r["verdict"] == "pass" for r in intervals)
    require(risk_checks and g == max(execution, floor), "risk/gas audit differs")
    require(all(wg[k] for k in ("positive_denominator", "lower_strict", "upper_inclusive")), "WOTS ceiling")
    require(og is None or all(og[k] for k in ("positive_denominator", "lower_strict", "upper_inclusive")), "Octopus ceiling")
    return {**v, "wots_ceiling": wg, "octopus_ceiling": og,
            "gas_paths": {"milli_numerator": num, "quotient": quotient, "remainder": remainder,
                          "rounded_compute": rounded, "execution": execution, "calldata_floor": floor,
                          "selected": "tie" if floor == execution else "floor" if floor > execution else "execution"},
            "thresholds": th, "signed_gaps": {"bytes": b-th["bytes"], "gas": g-th["gas"],
                                               "relative": fraction_json(relative_gap(v))},
            "strict_improvements": {**passes, "or": any(passes.values())},
            "record_against_fixed_ledger": "NEW RECORD" if any(passes.values()) else "NO IMPROVEMENT",
            "cap_slack": {"signing": 10_000_000-signing, "verifier": 450-h},
            "risk_enclosure_pass": risk_checks,
            "mmax_derived_without_hint": True,
            "attribution": "Same byte witness as public PR137" if (p["w"], b, q) in
                ((24, 2792, 65536), (22, 3000, 1048576)) else
                "Fixed-ledger comparison; PR135 is related prior gas-search work" if passes["gas"] else
                "Reproduced PR134 control; equality is not a strict improvement"}


def radix_rows():
    return [{"w": w, "l": (l := model.chain_length_audit(w)["ceil_chains"]),
             "S_min": model.ceildiv(62*l*(w-1), 100), "S_max": 86*l*(w-1)//100,
             "S_count": 86*l*(w-1)//100-model.ceildiv(62*l*(w-1), 100)+1,
             "exact_digest_power": w**l == 2**128} for w in RADICES]


def total_counts(payloads):
    return {key: sum(p["counts"][key] for _, p in payloads) for key in COUNT_FIELDS}


def expected_cardinality(radices):
    heights_and_depths = sum(sum(h % d == 0 for d in range(1, 7)) for h in range(10, 31))
    target_sums = sum(row["S_count"] for row in radix_rows() if row["w"] in radices)
    return len(Q) * heights_and_depths * (10*10 + 11*11) * target_sums


def lean_draft(rows):
    """Closed arithmetic only: Python supplies combinatorics, chooser and risk."""
    header = '''/- Generated by wide_summary.py. Self-contained Lean 4 arithmetic DRAFT.
   All distinct record rows from both tiers, compared only with the fixed ledger.
   Python computes nu (WOTS inclusion-exclusion), favorable/total Octopus subset
   counts, the first qualifying m (or fallback), and the certified occupancy
   enclosure. Those combinatorial identities, minimality of m, validity of the
   enclosure, and search completeness are NOT proved here. Numeric upper-bound
   inequalities below do not turn those Python results into a security proof.
   No claim of global optimality, QROM security or six-kernel certification.
   Each record happens to be PORS+FP; there are no record FORS+C rows to encode.
-/
import Init

set_option maxRecDepth 10000
set_option maxHeartbeats 0
namespace SphincsSearch.Wide

structure Params where
  n : Nat
  h : Nat
  d : Nat
  k : Nat
  a : Nat
  z : Nat
  w : Nat
  l : Nat
  s : Nat
  q : Nat
  m : Nat

def ceilDiv (x y : Nat) : Nat := (x + y - 1) / y
def roundEvenMilli (x : Nat) : Nat :=
  let quotient := x / 1000
  let remainder := x % 1000
  if remainder < 500 then quotient
  else if remainder > 500 then quotient + 1
  else quotient + quotient % 2

def domain (p : Params) : Prop :=
  p.n = 16 ∧ 10 ≤ p.h ∧ p.h ≤ 30 ∧ 1 ≤ p.d ∧ p.d ≤ 6 ∧ p.d ∣ p.h ∧
  6 ≤ p.k ∧ p.k ≤ 16 ∧ 8 ≤ p.a ∧ p.a ≤ 18 ∧ p.z = 0 ∧
  ((3 ≤ p.w ∧ p.w ≤ 24) ∨ p.w = 27 ∨ p.w = 31 ∨ p.w = 35 ∨ p.w = 41) ∧
  1 ≤ p.l ∧ p.w^(p.l-1) < 2^128 ∧ 2^128 ≤ p.w^p.l ∧
  ceilDiv (62*p.l*(p.w-1)) 100 ≤ p.s ∧ p.s ≤ (86*p.l*(p.w-1))/100 ∧
  (p.q = 2^16 ∨ p.q = 2^20) ∧
  (p.k-1)*p.a-ceilDiv 350 16 ≤ p.m ∧ p.m ≤ (p.k-1)*p.a-ceilDiv 350 16+19

def ftsBytes (p : Params) : Nat := 16*(p.k+p.m)
def hyperBytes (p : Params) : Nat := p.d*(16*(p.l+p.h/p.d)+4)
def sigBytes (p : Params) : Nat := 32+ftsBytes p+hyperBytes p
def studyHashes (p : Params) : Nat := 1+(p.k+p.m)+p.d*((p.w-1)*p.l-p.s+2)+p.h
def ledgerHashes (p : Params) : Nat := studyHashes p -- PORS adjustment is zero.
def hyperFixed (p : Params) : Nat := p.d*(2^(p.h/p.d)*(p.l*p.w+2)-1)
def wotsAttempts (p : Params) (nu : Nat) : Nat := ceilDiv (p.w^p.l) nu
def octopusAttempts (favorable total : Nat) : Nat := ceilDiv total favorable
def ftsSigning (p : Params) (favorable total : Nat) : Nat :=
  3*(p.k*2^p.a)-1+2*octopusAttempts favorable total
def signingHashes (p : Params) (nu favorable total : Nat) : Nat :=
  hyperFixed p+p.d*wotsAttempts p nu+ftsSigning p favorable total
def computeGas (p : Params) : Nat := roundEvenMilli (36117580+194204*ledgerHashes p)
def executionGas (p : Params) : Nat := 16*sigBytes p+computeGas p
def floorGas (p : Params) : Nat := 40*sigBytes p
def totalGas (p : Params) : Nat := max (executionGas p) (floorGas p)

'''
    pieces = [header]
    for row_id, row in rows.items():
        if not row["strict_improvements"]["or"]:
            continue
        p, c, gp, th = row["parameters"], row["components"], row["gas_paths"], row["thresholds"]
        require(p["scheme"] == "W+C_P+FP", "Lean template requires PORS record")
        b, h, g, signing, q = row["tuple"]
        risk = Fraction(row["security"]["literal"]["upper"])
        ns = row_id.replace("-", "_")
        entries = ", ".join(f"{k} := {p[src]}" for k, src in
                            (("n", "n"), ("h", "h"), ("d", "d"), ("k", "k"), ("a", "a"),
                             ("z", "z"), ("w", "w"), ("l", "l"), ("s", "S_wn"), ("q", "q_s"), ("m", "mmax")))
        pieces.append(f'''-- {row_id}: {row['attribution']}; roles: {', '.join(row['roles'])}.
namespace {ns}
def p : Params := {{ {entries} }}
-- Values supplied by Python; their combinatorial interpretation is external.
def nu : Nat := {c['wots_words']}
def favorable : Nat := {c['octopus_favorable_subsets']}
def total : Nat := {c['octopus_total_subsets']}
def riskUpperNumerator : Nat := {risk.numerator}
def riskUpperDenominator : Nat := {risk.denominator}

theorem parameterDomain : domain p := by
  unfold domain
  decide

theorem arithmeticWitness :
    0 < nu ∧ 0 < favorable ∧ favorable ≤ total ∧
    wotsAttempts p nu = {c['wots_attempts_per_layer']} ∧
    (wotsAttempts p nu-1)*nu < p.w^p.l ∧ p.w^p.l ≤ wotsAttempts p nu*nu ∧
    octopusAttempts favorable total = {c['octopus_attempts']} ∧
    (octopusAttempts favorable total-1)*favorable < total ∧
    total ≤ octopusAttempts favorable total*favorable ∧
    ftsBytes p = {c['fts_bytes']} ∧ hyperBytes p = {c['hypertree_bytes']} ∧
    hyperFixed p = {c['hypertree_fixed_signing_hashes']} ∧
    ftsSigning p favorable total = {c['fts_signing_hashes']} ∧
    studyHashes p = {c['study_verifier_hashes']} ∧
    (36117580+194204*ledgerHashes p)/1000 = {gp['quotient']} ∧
    (36117580+194204*ledgerHashes p)%1000 = {gp['remainder']} ∧
    computeGas p = {gp['rounded_compute']} ∧
    executionGas p = {gp['execution']} ∧ floorGas p = {gp['calldata_floor']} ∧
    (sigBytes p, ledgerHashes p, totalGas p, signingHashes p nu favorable total, p.q) =
      ({b}, {h}, {g}, {signing}, {q}) ∧
    signingHashes p nu favorable total ≤ 10000000 ∧ ledgerHashes p ≤ 450 ∧
    (sigBytes p < {th['bytes']} ∨ totalGas p < {th['gas']}) ∧
    0 < riskUpperDenominator ∧ riskUpperNumerator*2^128 ≤ riskUpperDenominator := by
  decide
end {ns}

''')
    pieces.append("end SphincsSearch.Wide\n")
    return "".join(pieces)


def build_summary(replay):
    commands, failures = [], []
    gates = {k: "fail" for k in ("baselines", "model", "coverage", "canonical", "replay")}
    report = {"schema": 1, "trunk": TRUNK, "gates": gates, "commands": commands,
              "failures": failures, "thresholds": THRESHOLDS,
              "scope": "Bounded reduction of pinned saved searches, with freshly evaluated finalists and explicitly scoped sequential replay.",
              "source_identities": {}, "manifests": [], "rows": {}, "tiers": {},
              "discrepancies": [
                  "FORS+C ledger H is study H+1. The q16 3204-byte historical baseline is track-only: its full-k predicate fails; cost reproduction is still required.",
                  "General radices use the least l with w^l >= 2^128. This is the study article's ceiling convention, not the pinned Sage helper's floor-division expression.",
                  "Exact integer WOTS/Octopus ceilings replace floating PMF arithmetic; PORS m is re-derived without saved hints.",
                  "Gas uses exact decimal coefficients, nearest ties-to-even, and ledger H; public PR134 used another execution proxy in its body.",
                  "NEW RECORD means strict improvement over the fixed task ledger, not novelty: both all-radix byte witnesses overlap public PR137; PR135 is prior gas work.",
              ],
              "conventions": {
                  "occupancy": "Binomial(q_s,2^-h) for a fixed instance; directed 100-digit decimal bounds and a geometric remaining-mass upper bound; both endpoints compared as exact fractions to 2^-128.",
                  "predicate": "PORS: clipped hypergeometric C(min(r*k,k*2^a),k)/C(k*2^a,k). FORS+C: require BOTH full-k FORS and forced-zero 2^-a times the k-1-tree factor.",
                  "WOTS": "Uniform radix-digit model; l is least with w^l>=2^128; per-layer work ceil(w^l/nu), nu the exact bounded-composition coefficient.",
                  "Octopus": "Exact subset DP in the pinned left-filled geometry; attempts ceil(total/favorable); m is first of 20 cutoffs with strict 100*PORS_weighted < 111*FC_weighted, else final cutoff.",
                  "H": "Ledger verifier count; adds one to study count only for FORS+C.",
                  "gas": "max(16*B+round_even((36117580+194204*H)/1000),40*B)",
                  "signer_prune": "Only d*(2^(h/d)*(l*w+2)-1)>10000000; omitted signing terms are nonnegative.",
                  "ties": "search.py: (metric,tuple); closest uses (min exact signed relative gap,gas,bytes,tuple); equal keys keep first in SHARDS order and original candidate order.",
              },
              "public_attribution": [
                  {"url": "https://github.com/MuncleUscles/post-quantum-signatures/pull/137",
                   "head": "a1c3693ba53873a19dc454abaf1324186e1bf5a8", "relation": "Overlapping byte witnesses; no independent novelty claim or adoption of its global lower-bound claim."},
                  {"url": "https://github.com/MuncleUscles/post-quantum-signatures/pull/135",
                   "head": "0e9787d2003105c634198c52e11c7c8127ed3f0a", "relation": "Prior EIP-7623 gas/byte tradeoff sweep; current minima are independently computed PORS rows."},
              ]}

    def gate_error(gate, exc):
        failures.append({"gate": gate, "reason": f"{type(exc).__name__}: {exc}"})

    hashes_ok = True
    for rel, expected in INPUT_SHA256.items():
        try:
            actual = file_hash(ROOT / rel)
            require(actual == expected, f"SHA-256 mismatch: {rel}: expected {expected}, found {actual}")
            report["source_identities"][rel] = actual
        except (OSError, ValueError) as exc:
            hashes_ok = False
            gate_error("coverage" if "/wide/" in rel else "model", exc)
    report["indexed_inputs"] = {"count": len(INPUT_SHA256), "all_match": hashes_ok,
                                 "index_sha256": sha256(canonical_bytes(INPUT_SHA256))}
    report["generator_sha256"] = file_hash(Path(__file__))
    try:
        provenance = read_json(HERE / "provenance.json")
        report["mathematical_sources"] = provenance["mathematical_sources"]
        report["context_sources"] = provenance["context_snapshots"]
    except (OSError, ValueError, KeyError) as exc:
        hashes_ok = False
        gate_error("model", exc)
    try:
        calibration = run_command(["sphincs_search/search.py", "selftest"], commands)
        require(calibration["gates"] == {"baselines": "pass", "model": "pass"}, "selftest gate failure")
        require(not calibration["failures"], "selftest failures")
        rows = {r["id"]: r for r in calibration["baselines"]}
        require(set(rows) == set(BASELINES), "baseline/control identities missing")
        for key, expected in BASELINES.items():
            require(rows[key]["computed"]["tuple"] == expected, f"required baseline tuple: {key}")
        report["baselines"] = {key: {"tuple": r["computed"]["tuple"],
            "parameters": r["computed"]["parameters"], "cost_checks": r["cost_checks"],
            "admission_checks": r["admission_checks"], "within_box": r["computed"]["within_box"],
            "literal_predicate": r["computed"]["security"]["literal"]["verdict"],
            "track_predicate": r["computed"]["security"]["track"] and r["computed"]["security"]["track"]["verdict"]}
            for key, r in rows.items()}
        gates["baselines"] = "pass"
        commands[-1]["outcome"] = calibration["gates"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        gate_error("baselines", exc)
    try:
        tests = run_command(["sphincs_search/tests.py"], commands, json_output=False)
        require(tests["tests"] == 10, "expected all 10 model tests")
        require(hashes_ok and gates["baselines"] == "pass", "input/baseline prerequisite failed")
        gates["model"] = "pass"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        gate_error("model", exc)

    payloads, manifests, all_slices, fresh_cache = [], {}, set(), {}
    coverage_ok = True
    try:
        expected_names = {f"{s}{suffix}.json" for s in SHARDS for suffix in ("", ".result")}
        require({p.name for p in (HERE / "wide").glob("*.json")} == expected_names, "missing/extra manifest/result files")
    except (OSError, ValueError) as exc:
        coverage_ok = False
        gate_error("coverage", exc)
    checked_finalists = 0
    for shard in SHARDS:
        try:
            manifest = read_json(HERE / "wide" / f"{shard}.json")
            slices, size, pruned = validate_manifest(shard, manifest)
            require(not (slices & all_slices), f"{shard}: overlaps another manifest")
            all_slices.update(slices)
            saved = read_json(HERE / "wide" / f"{shard}.result.json")
            payload = raw_payload(shard, saved)
            checks = count_checks(payload, size)
            require(payload["counts"]["pruned_signer_lower_bound"] == pruned, "independent signer prune cardinality")
            checked_finalists += validate_minima(payload, manifest, fresh_cache)
            for alias, value in saved.get("sha256", {}).items():
                rel = {"manifest": f"sphincs_search/wide/{shard}.json", "model_py": "sphincs_search/model.py",
                       "search_py": "sphincs_search/search.py", "model.py": "sphincs_search/model.py",
                       "search.py": "sphincs_search/search.py", f"{shard}.json": f"sphincs_search/wide/{shard}.json"}.get(alias, alias)
                require(rel in INPUT_SHA256 and value == INPUT_SHA256[rel], f"{shard}: saved input hash {alias}")
            payloads.append((shard, payload))
            manifests[shard] = manifest
            report["manifests"].append({"shard": shard, "payload_location": "search_output" if shard == "pors-g1" else "top level",
                "manifest_sha256": INPUT_SHA256[f"sphincs_search/wide/{shard}.json"],
                "result_sha256": INPUT_SHA256[f"sphincs_search/wide/{shard}.result.json"],
                "payload_sha256": sha256(canonical_bytes(payload)), "slices": len(slices), "cardinality": size,
                "counts": payload["counts"], "checks": {**checks, "independent_prune_count": True},
                "empty_query_minima": [q for q, m in payload["minima"].items() if m["bytes"] is None]})
        except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
            coverage_ok = False
            gate_error("coverage", ValueError(f"{shard}: {exc}"))
    try:
        require(all_slices == expected_space(RADICES), "union differs from intended axes")
        require(total_counts(payloads)["enumerated"] == expected_cardinality(RADICES),
                "aggregate cardinality differs from independently calculated axes product")
        require(len(payloads) == 18 and hashes_ok and coverage_ok, "incomplete or mismatching evidence")
        gates["coverage"] = "pass"
    except ValueError as exc:
        gate_error("coverage", exc)
    report["coverage"] = {"complete_disjoint_slices": len(all_slices), "expected_slices": len(expected_space(RADICES)),
        "expected_cardinality": expected_cardinality(RADICES),
        "fresh_finalist_occurrences": checked_finalists, "distinct_fresh_finalists": len(fresh_cache),
        "method": "Every (scheme,h,a,w) slice has exactly the full intended d,k,q,S axes; slices are disjoint and their union equals the independently generated expected set.",
        "q_s": list(Q), "h": [10, 30], "d": "all positive divisors of h up to 6", "n": 16,
        "FORS_C": {"k": [6, 15], "a": [11, 20], "z": "a"},
        "PORS_FP": {"k": [6, 16], "a": [8, 18], "z": 0, "m": "derived, not an axis"},
        "radices": radix_rows(), "S": "all integers ceil(62*l*(w-1)/100)..floor(86*l*(w-1)/100) inclusive",
        "excluded": "Other n,h,d,k,a,z,w,l,S; plain FORS; this is not a universal optimum."}
    report["counts"] = total_counts(payloads)
    c = report["counts"]
    report["coverage"]["aggregate_count_identities"] = {
        "assigned": c["partition_assigned"] == c["evaluated"]+c["errors"]
            +c["pruned_signer_lower_bound"]+c["pruned_invalid_domain"],
        "evaluated": c["evaluated"] == c["accepted"]+c["rejected_box"]+c["unresolved"]}

    try:
        canonical = run_command(["sphincs_search/search.py", "search", "--input", "sphincs_search/canonical.json"], commands)
        payload = {key: canonical[key] for key in RAW_FIELDS}
        cardinality = sum(1 for _ in search.enumerate_manifest(read_json(HERE / "canonical.json")))
        checks = count_checks(payload, cardinality)
        actual = sha256(canonical_bytes(payload))
        require(actual == CANONICAL_SHA256, f"canonical replay payload mismatch: {actual}")
        report["canonical"] = {"payload_sha256": actual, "counts": payload["counts"], "checks": checks,
            "q_verdicts": payload["q_verdicts"], "minima": {q: {m: row and
                {"tuple": (row["evaluation"] if m == "closest" else row)["tuple"],
                 "parameters": (row["evaluation"] if m == "closest" else row)["parameters"]}
                for m, row in minima.items()} for q, minima in payload["minima"].items()}}
        commands[-1]["outcome"] = {"canonical_payload_matches": True, "counts": payload["counts"]}
        gates["canonical"] = "pass"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        gate_error("canonical", exc)

    replay_rows = []
    saved_by_shard = dict(payloads)
    for shard in replay:
        try:
            require(shard in saved_by_shard, "validated saved evidence missing")
            rerun = run_command(["sphincs_search/search.py", "search", "--input", f"sphincs_search/wide/{shard}.json"], commands)
            saved = saved_by_shard[shard]
            matches = {key: rerun[key] == saved[key] for key in RAW_FIELDS}
            require(rerun["manifest"] == manifests[shard], "replay manifest differs")
            count_checks(rerun, saved["counts"]["enumerated"])
            replay_rows.append({"shard": shard, "fields_match": matches, "pass": all(matches.values())})
            commands[-1]["outcome"] = {"all_saved_fields_match": all(matches.values()), "counts": rerun["counts"]}
            require(all(matches.values()), f"{shard}: replay mismatch: {[k for k, ok in matches.items() if not ok]}")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            gate_error("replay", exc)
    if replay and len(replay_rows) == len(replay) and all(r["pass"] for r in replay_rows):
        gates["replay"] = "pass"
    elif not replay:
        gate_error("replay", ValueError("no independent shard replay requested; --replay none cannot pass"))
    report["replay"] = {"selected": list(replay), "checked": replay_rows,
        "full_wide_replay": "pass" if gates["replay"] == "pass" and len(replay) == len(SHARDS) else "not completed in this invocation",
        "scope": "The replay gate covers only selected shards. All 18 saved payloads are separately hash/coverage/count/finalist checked.",
        "full_command": "python3 -B sphincs_search/wide_summary.py --replay all --output test/scratch/wide-full.json --lean-output test/scratch/WideWitness.lean"}

    eligible = all(v == "pass" for v in gates.values())
    rows_by_key = {}
    for tier, selected in (("exact", [(s, p) for s, p in payloads if s.endswith("-exact")]), ("all", payloads)):
        tier_report = {"radices": [4, 16] if tier == "exact" else list(RADICES),
                       "shards": [s for s, _ in selected], "counts": total_counts(selected), "queries": {}}
        for q, minima in reduce_minima(selected).items():
            out = {"thresholds": THRESHOLDS[q]}
            for metric, winner in minima.items():
                if winner is None:
                    out[metric] = None
                    continue
                shard, saved = winner
                v = saved["evaluation"] if metric == "closest" else saved
                p = dict(v["parameters"])
                p.pop("mmax", None)
                # Re-evaluate the reduced winner separately from the shard audit.
                fresh = model.evaluate(p)
                require(fresh == v, "reduced winner changed on fresh evaluation")
                key = canonical_bytes(p)
                if key not in rows_by_key:
                    row_id = f"row-{len(rows_by_key)+1}"
                    rows_by_key[key] = row_id
                    report["rows"][row_id] = {**enriched_row(fresh), "roles": []}
                row_id = rows_by_key[key]
                report["rows"][row_id]["roles"].append(f"{tier}/q{16 if int(q) == Q[0] else 20}/{metric}")
                out[metric] = {"row": row_id, "source_shard": shard, "parameters": fresh["parameters"], "tuple": fresh["tuple"]}
                if metric == "closest":
                    out[metric]["relative_gap"] = fraction_json(relative_gap(fresh))
            better = bool(out["bytes"] and (out["bytes"]["tuple"][0] < THRESHOLDS[q]["bytes"]
                                           or out["gas"]["tuple"][2] < THRESHOLDS[q]["gas"]))
            out["strict_or_improvement"] = better
            out["verdict"] = "INCOMPLETE" if not eligible else "NEW RECORD" if better else "NO IMPROVEMENT"
            tier_report["queries"][q] = out
        report["tiers"][tier] = tier_report
    # Never present failed-gate candidates as admitted records.
    for row in report["rows"].values():
        row["gated_verdict"] = row["record_against_fixed_ledger"] if eligible else "INCOMPLETE"
    draft = lean_draft(report["rows"]) if eligible else None
    report["lean"] = {"path": "sphincs_search/WideWitness.lean",
        "status": "arithmetic draft; actual compiler status is recorded in the item result.json",
        "generated": draft is not None, "sha256": sha256(draft.encode()) if draft else None,
        "record_rows": [k for k, v in report["rows"].items() if v["strict_improvements"]["or"]] if eligible else [],
        "python_obligations": ["WOTS coefficient", "Octopus total/favorable subset counts", "first qualifying m or fallback",
                               "certified occupancy risk enclosure and predicate", "bounded search coverage and minima"]}
    report["status"] = "pass" if eligible else "fail"
    return report, draft


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", nargs="+", default=["pors-g1"], metavar="SHARD",
                        help="shard names, all, or none (none explicitly fails replay gate)")
    parser.add_argument("--output", default="sphincs_search/wide_summary.json")
    parser.add_argument("--lean-output", default="sphincs_search/WideWitness.lean")
    parser.add_argument("--check", action="store_true", help="compare generated bytes, write neither file")
    args = parser.parse_args(argv)
    if args.replay == ["all"]:
        replay = SHARDS
    elif args.replay == ["none"]:
        replay = ()
    else:
        require(len(set(args.replay)) == len(args.replay) and set(args.replay) <= set(SHARDS), "unknown/duplicate replay shard")
        replay = tuple(s for s in SHARDS if s in args.replay)
    report, draft = build_summary(replay)
    data = json.dumps(report, indent=2, sort_keys=True) + "\n"
    outputs = [(ROOT / args.output, data)]
    if draft is not None:
        outputs.append((ROOT / args.lean_output, draft))
    outcome = {"status": report["status"], "gates": report["gates"], "failures": report["failures"],
               "output": args.output, "check": args.check}
    if args.check:
        # Preserve evidence-gate failures instead of hiding them behind the
        # unsurprising mismatch with an earlier successful generated report.
        if report["status"] == "pass":
            try:
                for path, content in outputs:
                    require(path.read_text(encoding="utf-8") == content, f"deterministic output mismatch: {path.name}")
            except (OSError, ValueError) as exc:
                outcome = {**outcome, "status": "fail", "gates": {**report["gates"], "deterministic_outputs": "fail"},
                           "failures": [*report["failures"], {"gate": "deterministic_outputs", "reason": str(exc)}]}
    else:
        for path, content in outputs:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    print(json.dumps(outcome, sort_keys=True))
    return 0 if outcome["status"] == "pass" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"status": "fail", "gates": {"execution": "fail"},
                          "failures": [f"{type(exc).__name__}: {exc}"]}, sort_keys=True))
        raise SystemExit(1)
