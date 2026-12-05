# Offline SPHINCS- parameter search

This Python 3 standard-library tool calibrates the [pinned parameter study](https://github.com/nconsigny/EVM-SPHINCs-Parameters/tree/00d4244949b27dd5e419d988037f55918b8aa7a6) against the [PR #132](https://github.com/MuncleUscles/post-quantum-signatures/pull/132) and [PR #134](https://github.com/MuncleUscles/post-quantum-signatures/pull/134) records. It evaluates `W+C_F+C`, `W+C` and `W+C_P+FP` at any positive `d` dividing `h`, including `d=1`. All calculations run offline. `provenance.json` records revision and SHA-256 for the fetched mathematical sources and record fixtures. `model.py` is an independent standard-library transcription; no Sage, SciPy, or Monte Carlo is used.

## Commands

From the repository root:

```sh
python3 sphincs_search/search.py selftest
python3 sphincs_search/tests.py
python3 sphincs_search/search.py evaluate --input sphincs_search/example.json
python3 sphincs_search/search.py search --input sphincs_search/smoke.json
python3 sphincs_search/search.py search --input sphincs_search/bounded.json
```

Each command writes JSON to stdout, except `tests.py`, which uses `unittest`. `evaluate` and `search` accept `--output FILE`; `--input -` reads standard input. A calibration gate fails with exit code 1. Invalid input fails with exit code 2. A search reports `complete=false` when a risk interval remains unresolved or an unexpected evaluation error occurs; such candidates are never accepted.

`evaluate` reads one JSON parameter object:

```json
{"scheme":"W+C_F+C","n":16,"h":13,"d":1,"k":10,"a":16,"z":16,"w":16,"l":32,"S_wn":359,"q_s":65536}
```

All fields are integers except `scheme`. PORS+FP also requires integer `mmax`; other schemes omit it. `z` is required for FORS+C and must be at least `a`; for the other schemes it may be omitted or zero. `n=16` is the pinned 128-bit study domain. `l` is explicit and must have `w^l >= 2^128`; the tool does not silently use the pinned `compute_wots_l` floor expression. For non-power-of-two radices, choose `l` explicitly and treat its costs as an extension of the paper's sample rows. If `w^l > 2^128`, uniform sampling over the full word space is a cost-model assumption, not a proven digest mapping. `q_s` is the number of signing queries, not its logarithm, and the evaluator bounds it to at most 2^20; the two reported benchmark budgets are 2^16 and 2^20. The output contains `tuple` in the exact order `(sig_bytes, verifier_hashes, gas, signing_hashes, q_s)`, component counts, a bounded security interval, per-cap results and `within_box`.

`search` reads a finite manifest with `schema: 1` and `cases`. Each case is a Cartesian product of fields as in `evaluate`: a scalar is a singleton, an array is an explicit list, and `{"start":320,"stop":380,"step":1}` is an inclusive integer range. The candidate order is case order followed by field order `scheme,n,h,d,k,a,z,w,l,S_wn,mmax,q_s`, with the rightmost varying fastest. `--partition-count N --partition-index I` assigns global candidate index modulo `N`; this is deterministic. The JSON reports enumerated and assigned counts, safe signer lower-bound and invalid-domain pruning, evaluated/rejected/accepted/unresolved counts, completion per partition, and separate byte and gas minima for each query budget. `whole_manifest_complete` is true only for a complete one-partition run. `closest` uses the smaller exact *relative* gap to either fixed threshold, with gas and bytes as tie breakers. The search keeps an accepted candidate only when signing hashes are at most 10,000,000, verifier hashes are at most 450, and the conditional predicate is proved at least 128 bits by the interval bound.

## Calibration and bounded result

`selftest` recomputes all three fixture tuples from `baselines.json`, including exact WOTS word counts, exact Octopus favorable subset counts and attempts, signer and verifier components, security predicate, and gas. The PR #132 tuple is `(3204, 316, 148750, 6170357, 65536)`. PR #134 gives `(2920, 369, 154499, 9352009, 65536)` and `(3096, 384, 160228, 9470293, 1048576)` under the task's decimal gas formula. All three are computed by `evaluate`, then compared with fixtures. A mismatch fails the gate.

`selftest.chain_audits` computes floor and ceiling chain counts with integer powers. For radix 8, the floor is 42 chains and the minimum that covers a 128-bit word space is 43; radix 16 is exactly 32. The evaluator rejects a shorter chain count and keeps longer counts explicit.

`smoke.json` enumerates 10 candidates: three FORS+C target sums `334..336`, three q16 PORS target sums `355..357`, three q20 PORS target sums `353..355`, and one plain FORS case. The completed run accepts seven. `bounded.json` enumerates 113 explicit candidates: FORS+C `(n,h,d,k,a,z,w,l,q_s)=(16,13,1,10,16,16,16,32,65536)` at every `S_wn=320..380`; q16 PORS+FP `(16,24,2,9,13,0,16,32,mmax=83,65536)` and q20 PORS+FP `(16,24,2,8,16,0,16,32,mmax=95,1048576)` each at every `S_wn=345..370`. These are **local bounded searches**, not global floors over all parameters. The completed sweep accepts 62 candidates, rejects 51 on the benchmark box, and has no unresolved evaluations.

Against the fixed thresholds, the bounded search's q16 gas minimum is **NEW RECORD**: `(3204, 292, 144089, 9959808, 65536)` at FORS+C `(n,h,d,k,a,z,w,l,S_wn)=(16,13,1,10,16,16,16,32,359)`. The q16 byte minimum remains 2,920 B. At q20 the verdict is **NO IMPROVEMENT**: the closest byte/gas minima are the 3,096 B / 160,228 gas PR #134 fixture. `RecordWitness.lean` is a draft arithmetic theorem for the q16 result; it has not been run through a Lean checker and does not prove the occupancy predicate or WOTS counting lemma. The track README mentions a stronger open gas target from PR #135; this tool makes no priority or global optimality claim.

## Equations and conventions

For `u=h/d`, WOTS+C target count `nu` is the integer coefficient of `(1+x+...+x^(w-1))^l` at `S_wn`, computed by inclusion-exclusion. Each layer's expected counter attempts are `ceil(w^l/nu)`. The full hypertree signer count is `d*(2^u*(l*w+2)-1) + d*ceil(w^l/nu)`. FORS+C adds `(k-1)*(3*2^a-1)+1+2*2^z`; plain FORS adds `k*(3*2^a-1)+1+2`. PORS+FP adds `3*k*2^a-1+2*ceil(C(k*2^a,k)/F)`, where `F` is the exact number of `k`-subsets with Octopus authentication frontier size at most `mmax`. The dynamic program recursively counts such subsets in the study's left-filled tree. It reproduces both PR #134 favorable-subset counts. `mmax` is explicit input: the study's 20-step gas-ratio *chooser* is not reproduced, so searches must enumerate or supply thresholds.

Signature bytes are 32 randomness bytes, 16 bytes per serialized node, and four counter bytes per XMSS layer. Verifier hashes use the pinned WOTS count `(w-1)*l-S_wn+2` per layer, plus message, few-time-signature, and Merkle-path hashes. PR #132's credited ledger reports **316** hashes where the pinned `costs.sage` function reports **315** for its baseline. For `W+C_F+C`, the output `tuple` applies the ledger's one-hash adjustment and exposes the raw `study_verifier_hashes` in `components`. This is a reporting convention for the comparison, not a claim that the pinned study counts that extra hash. PORS+FP baselines agree without adjustment. The task's gas rule is exactly `max(16*B + round(36117.58 + 194.204*H), 40*B)` with decimal coefficients and ties to even. This differs from the longer regression coefficients in pinned `costs.sage` and from the alternative calibrated gas values in PR #134's body.

The risk predicate is the study's binomial occupancy mixture. Plain FORS uses `(1-(1-2^-a)^r)^k`; FORS+C uses the PR #132 conditional convention `2^-z*(1-(1-2^-a)^r)^(k-1)`; PORS+FP uses `C(min(r*k,k*2^a),k)/C(k*2^a,k)`. The PR #132 forced-zero formula extends `security.sage`, which implements only plain FORS and PORS+FP. Directed 100-digit decimal bounds enclose each binomial mass and conditional factor. After the peak, a geometric bound encloses the *entire* remaining binomial tail, using the next mass and the decreasing mass ratio. Exact rational comparison of the decimal bounds with `2^-128` determines pass/fail. Cases unresolved after 20,000 terms, or whose interval straddles the threshold, fail closed. This is the study's conditional classical predicate, not a full cryptographic-security claim. The signer count is expected hashes under independent uniform grinding, not a worst-case bound. No deployed gas measurement, QROM reduction, arbitrary digest size, or global lower bound is claimed.
