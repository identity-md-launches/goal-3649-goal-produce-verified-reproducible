# Offline SPHINCS- parameter searches

The Python standard-library tool reproduces the PR #132 and PR #134 costs and searches the Cartesian grid in [canonical.json](canonical.json). The grid fixes 16-byte hashes and the two query budgets. It enumerates every positive divisor of each listed height, both WOTS+C radices with their respective target sums, and every listed FORS+C, plain FORS, and PORS+FP shape. The verdict compares strictly against the fixed task thresholds within this grid.

## Replay

Run from the repository root. The evaluator, self-test and searches run offline. The report additionally takes a local copy of the pinned floating-point PMF for comparison and verifies its SHA-256 before importing it. [Source revisions and hashes](provenance.json)

```sh
python3 -B sphincs_search/search.py selftest
python3 -B sphincs_search/tests.py
python3 -B sphincs_search/search.py evaluate --input sphincs_search/example.json
python3 -B sphincs_search/search.py search --input sphincs_search/canonical.json
python3 -B sphincs_search/search.py search --input sphincs_search/canonical.json --partition-count 2 --partition-index 0
python3 -B sphincs_search/search.py search --input sphincs_search/canonical.json --partition-count 2 --partition-index 1

mkdir -p test/scratch/engine
curl -fsSL https://raw.githubusercontent.com/nconsigny/EVM-SPHINCs-Parameters/00d4244949b27dd5e419d988037f55918b8aa7a6/octopus_pmf.py -o test/scratch/engine/octopus_pmf.py
python3 -B sphincs_search/report.py --pmf test/scratch/engine/octopus_pmf.py
```

Search emits candidate counts, byte and gas minima, and the closest admissible candidate for each query budget. The closest row minimizes the smaller signed relative gap to either threshold, using exact fractions. Shards assign candidate indices modulo the partition count. In the two-shard replay, indices 0 and 1 select q16 and q20 respectively. The report checks partition accounting and agreement with the full run. Any unresolved evaluation, invalid row or evaluation error marks the affected partition incomplete. `smoke.json` and `bounded.json` remain available for smaller sweeps.

## Results and admission

| Budget | Verdict against fixed thresholds | Byte minimum | Gas minimum | Closest tuple `(B,H,gas,signing,q_s)` |
| --- | --- | ---: | ---: | --- |
| q16 | NEW RECORD | 2,920 | 143,520 | `(3588, 219, 143520, 8282621, 65536)` |
| q20 | NO IMPROVEMENT | 3,096 | 160,228 | `(3096, 384, 160228, 9470293, 1048576)` |

The q16 gas minimum uses FORS+C with `(n,h,d,k,a,z,w,l,S_wn)=(16,14,1,9,17,17,4,64,136)`. Its study and ledger verifier counts are 218 and 219. [Draft Lean arithmetic witness](CanonicalWitness.lean)

The historical self-test checks 2,920 B and 3,096 B for PR #134 and 3,204 B for PR #132. PR #132 and the old `example.json` candidate at `S_wn=359` are track-only. Their forced-zero predicate passes and their full-k predicate fails. The old draft remains labeled track-only. [Historical arithmetic draft](RecordWitness.lean)

## Model

- The risk calculation mixes a binomial occupancy mass over a fixed instance with the conditional forgery factor. Plain FORS uses `(1-(1-2^-a)^r)^k`. FORS+C requires that bound and the track bound `2^-a*(1-(1-2^-a)^r)^(k-1)` at `z=a). PORS+FP uses `C(min(r*k,k*2^a),k)/C(k*2^a,k)`. The tool caches bounds by risk shape. It encloses positive arithmetic with directed 100-digit decimal operations, using repeated multiplication for powers. Once occupancy ratios drop below one, the upper bound adds the entire remaining mass bounded by a geometric series with the next mass and ratio. It compares both endpoints to `2^-128` as exact fractions.
- WOTS+C counter work is `ceil(w^l/nu)` in each layer. The evaluator calculates the integer coefficient `nu` by inclusion-exclusion. The only canonical search prune uses the fixed hypertree signer count `d*(2^(h/d)*(l*w+2)-1)`. The remaining signing terms are nonnegative.
- An exact dynamic program caches left-filled Octopus frontier counts by geometry. The PORS chooser starts at `(k-1)*a-ceil(350/16)`. It selects the first of 20 consecutive thresholds where gas-weighted PORS signing work is strictly below 111% of FORS+C signing work, or the final threshold if none qualifies. Each comparison uses the exact ceiling of Octopus grinding attempts and includes the per-layer rounded WOTS work. An optional input `mmax` asserts the derived value. The report compares pinned floating-point PMF rounding with the exact attempt counts on the historical and search finalists.
- The box uses expected signing hashes at most 10,000,000 and ledger verifier hashes at most 450. Ledger verifier work adds one hash to the study count for FORS+C. Gas is `max(16*B+round_even((36117580+194204*H)/1000),40*B)`. The evaluator emits both verifier counts via the tuple and components.

The search covers the requested discrete parameter space and the conditional classical occupancy model. The Lean draft states the arithmetic witness and awaits a Lean check. [Pinned study sources](https://github.com/nconsigny/EVM-SPHINCs-Parameters/tree/00d4244949b27dd5e419d988037f55918b8aa7a6)

## Wide offline replay

[wide_summary.py](wide_summary.py) integrates the 18 wide manifests and their saved results from trunk `4a2c0aa27222e012dbcee050ba60193f80412877`. [Deterministic report](wide_summary.json) · [Generated arithmetic draft](WideWitness.lean). Python uses only its standard library; all commands below run offline from the repository root.

```sh
# Regenerate the report and Lean draft. Default independent replay: pors-g1.
python3 -B sphincs_search/wide_summary.py

# Repeat all default gates and compare both generated files byte for byte.
python3 -B sphincs_search/wide_summary.py --check

# Replay EVERY wide manifest, in sequence, comparing with the saved payloads.
python3 -B sphincs_search/wide_summary.py --replay all --output test/scratch/wide-full.json --lean-output test/scratch/WideWitness.lean

# Alternatively select one or several shard names; never runs them concurrently.
python3 -B sphincs_search/wide_summary.py --replay fc-exact pors-g1 --output test/scratch/wide-selected.json --lean-output test/scratch/WideWitness.lean

# Optional separate arithmetic check, using Lean 4.36.0.
lean sphincs_search/WideWitness.lean
```

Every invocation runs `search.py selftest`, `tests.py`, and a fresh `search.py search --input sphincs_search/canonical.json`. The self-test must reproduce the complete q16 PORS tuple `(2920, 369, 154499, 9352009, 65536)`, q16 FORS+C tuple `(3204, 316, 148750, 6170357, 65536)`, and q20 control `(3096, 384, 160228, 9470293, 1048576)`. The FORS+C historical row reproduces costs but fails the full-k predicate, so it is not admitted as a wide-search candidate.

The source embeds SHA-256 identities for the numerical engine, tests, fixtures, canonical grid, provenance, all manifests, and all saved results. It requires the complete intended axes and disjoint coverage, validates each cardinality and the signer-prune count independently, and checks both identities:

```text
partition_assigned = evaluated + pruned_signer_lower_bound + pruned_invalid_domain + errors
evaluated = accepted + rejected_box + unresolved
```

Errors, invalid rows and unresolved predicates must all be zero. Every saved finalist is freshly evaluated, with `mmax` removed from its input so the chooser must derive it again. The reduced winners are separately re-evaluated. Empty q20 minima in `fc-g8` and `pors-g8` are legitimate and are skipped in reductions. `pors-g1` is read from its full `search_output` object; every other shard is read at top level. Wrapper summaries are not substituted for the full evidence.

The default `replay` gate covers **pors-g1 only** and compares all raw counts, minima, rejection counts, partition flags and verdicts. All 18 saved payloads undergo the separate coverage/hash/count/finalist gates. A full fresh replay of all 18 shards was **not run for this integration**; use `--replay all` above to perform it. The canonical replay also matches a pinned digest of its complete numerical output. Missing input, stale hash, mismatch, or failed prerequisite causes a nonzero exit and an explicit failed gate; candidate verdicts become `INCOMPLETE`. `--replay none` deliberately fails the replay gate. `--check` writes neither generated file.

## Wide bounded space and conventions

Both query budgets are searched, with `n=16`, every `h=10..30`, and every positive divisor `d` of `h` with `d<=6`. FORS+C uses every `k=6..15`, `a=11..20`, `z=a`. PORS+FP uses every `k=6..16`, `a=8..18`, `z=0`, with derived `mmax`. Radices are every integer `3..24` plus `27,31,35,41`. For each radix, `l` is the least integer with `w^l >= 2^128`; every integer `S_wn` from `ceil(62*l*(w-1)/100)` through `floor(86*l*(w-1)/100)` is included. The JSON gives each radix's exact `l`, endpoints and cardinality.

The **exact tier** restricts this grid to `w=4,16`, where `w^l=2^128`; the **all tier** uses all listed radices. Both tiers use exact integer costs and certified decimal risk enclosures. “Exact” does not mean that other radices use approximate cost arithmetic. This is a bounded grid, not a proof over all possible depths, heights, radices, chain lengths or target sums.

The uniform radix-digit grinding model and ceiling chain length follow the article's word-capacity convention. They differ from the pinned Sage helper's floor-division expression for general radices. A concrete digest encoding and a full cryptographic reduction are outside this report. Occupancy is binomial for a fixed instance, with directed 100-digit decimal bounds and an explicit geometric tail. PORS uses the clipped hypergeometric forgery factor; FORS+C must pass both the full-k and forced-zero predicates. All admitted upper bounds are compared to `2^-128` as exact fractions.

WOTS work is rounded up separately in each layer. Octopus favorable subsets are counted exactly in the left-filled geometry, and grinding attempts are rounded up. The PORS chooser uses the first of its 20 thresholds passing the strict gas-weighted ratio, or the final fallback. Ledger `H` adds one to the study count only for FORS+C. Gas is `max(16*B + round_even((36117580+194204*H)/1000), 40*B)`, including ties-to-even. Reduction uses `search.py` ordering `(metric,tuple)` and retains the first exact tie in manifest/candidate order. The closest row minimizes the smaller signed relative byte/gas gap, then gas, bytes and the tuple, using exact fractions.

## Wide results

All values below are emitted by `wide_summary.py`. Tuples are `(sig_bytes, verifier_hashes, gas, signing_hashes, q_s)`. The strict verdict is byte improvement **OR** gas improvement against the fixed ledger; equality is not an improvement. The ledger is `(2920 bytes,148750 gas)` for q16 and `(3096 bytes,160228 gas)` for q20.

| Tier | Budget | Byte minimum tuple | Gas minimum tuple | Verdict |
| --- | --- | --- | --- | --- |
| exact | q16 | `(2920, 369, 154499, 9352009, 65536)` | `(3284, 205, 131360, 9992863, 65536)` | NEW RECORD |
| exact | q20 | `(3096, 384, 160228, 9470293, 1048576)` | `(3096, 384, 160228, 9470293, 1048576)` | NO IMPROVEMENT |
| all | q16 | `(2792, 449, 167987, 9698479, 65536)` | `(3188, 208, 127520, 9980271, 65536)` | NEW RECORD |
| all | q20 | `(3000, 450, 171509, 9903881, 1048576)` | `(3672, 272, 147693, 8717353, 1048576)` | NEW RECORD |

All seven distinct rows below use `scheme=W+C_P+FP`, `n=16`, `z=0`. Together with these common fields, the table states every parameter. Negative gaps indicate strict improvement; a row's other metric may be worse than the ledger. The JSON additionally includes each full risk enclosure, predicate/cap flags, WOTS and Octopus ceiling certificates, chosen `mmax` details, both gas paths and exact signed relative gaps.

| Row | q_s | h | d | k | a | w | l | S_wn | derived mmax | Byte gap | Gas gap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| row-1 | 65536 | 24 | 2 | 9 | 13 | 16 | 32 | 356 | 83 | +0 | +5749 |
| row-2 | 65536 | 15 | 1 | 10 | 15 | 4 | 64 | 129 | 114 | +364 | -17390 |
| row-3 | 1048576 | 24 | 2 | 8 | 16 | 16 | 32 | 354 | 95 | +0 | +0 |
| row-4 | 65536 | 24 | 2 | 9 | 13 | 24 | 28 | 480 | 83 | -128 | +19237 |
| row-5 | 65536 | 14 | 1 | 9 | 17 | 5 | 56 | 160 | 118 | +268 | -21230 |
| row-6 | 1048576 | 24 | 2 | 8 | 16 | 22 | 29 | 450 | 95 | -96 | +11281 |
| row-7 | 1048576 | 26 | 2 | 9 | 14 | 6 | 50 | 180 | 92 | +576 | -12535 |

The selected rows (byte / gas / closest) are **exact q20**: row-3 / row-3 / row-3; **exact q16**: row-1 / row-2 / row-2; **all q20**: row-6 / row-7 / row-7; **all q16**: row-4 / row-5 / row-5.

| Tier | Enumerated = assigned | Evaluated | Signer-bound pruned | Accepted | Rejected box |
| --- | ---: | ---: | ---: | ---: | ---: |
| exact | 3,771,586 | 2,531,334 | 1,240,252 | 84,732 | 2,446,602 |
| all | 70,957,354 | 45,808,438 | 25,148,916 | 750,856 | 45,057,582 |

The all-tier union contains 11,466 disjoint `(scheme,h,a,w)` slices. Each slice contains every intended `d,k,q_s,S_wn` combination. Errors, invalid domains and unresolved predicates are zero in both tiers. The all tier includes the exact tier, so the two totals must not be added.

“NEW RECORD” is only a comparison to the task's fixed ledger. The all-tier byte rows reproduce the already-public [PR137 witnesses](https://github.com/MuncleUscles/post-quantum-signatures/pull/137), with the same parameters and costs; this report claims no novelty for those rows. [PR135](https://github.com/MuncleUscles/post-quantum-signatures/pull/135) is prior gas-floor/tradeoff work. The PORS gas winners here are independently replayed model results, not a claim that this bounded grid establishes a universal gas floor. The exact-tier byte rows reproduce [PR134](https://github.com/MuncleUscles/post-quantum-signatures/pull/134).

`WideWitness.lean` is generated from the five distinct improving rows across both tiers. It states domain and divisibility facts, minimum word capacity, WOTS/Octopus ceiling inequalities, signature and signing equations, study/ledger verifier counts, the rounded compute branch, both gas paths, full tuples, inclusive caps and strict ledger improvement. It also checks the numeric upper-bound inequalities. Python supplies the WOTS coefficient, Octopus counts, first qualifying `mmax`, validity of the occupancy enclosure and all search-completeness/minimum claims; those are explicitly not Lean theorems here.

The self-contained arithmetic draft was checked successfully with **Lean 4.36.0**. `#print axioms` reports no axioms for its five arithmetic theorems; its five domain theorems depend on the standard `propext` axiom. This is an ordinary Lean compiler/kernel check, not a six-kernel certification or a formal security proof. The integration result records the exact commands, outcomes, remaining scope limits and source identities.
