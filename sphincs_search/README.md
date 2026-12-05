# Canonical offline SPHINCS- parameter search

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
