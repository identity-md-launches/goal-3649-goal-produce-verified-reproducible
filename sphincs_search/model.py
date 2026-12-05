"""Offline integer and certified-decimal SPHINCS- study cost model.

This is a transcription of the pinned costs.sage/security.sage conventions, with
an exact combinatorial Octopus frontier count. No Sage or SciPy is required.
"""
from __future__ import annotations

from decimal import Decimal, localcontext, ROUND_FLOOR, ROUND_CEILING
from functools import lru_cache
from fractions import Fraction
from math import comb


SCHEMES = ("W+C_F+C", "W+C", "W+C_P+FP")
LIMIT = Fraction(1, 2 ** 128)
TAIL_TARGET = Decimal("1e-55")
SIGNING_LIMIT = 10_000_000
VERIFIER_LIMIT = 450


def ceildiv(x: int, y: int) -> int:
    return (x + y - 1) // y


def chain_length_audit(w: int, n: int = 16) -> dict:
    """Integer floor/ceil of log_w(2^(8n)), without floating-point logs."""
    if w < 2 or n < 1:
        raise ValueError("bad chain length parameters")
    target = 1 << (8*n)
    value, ceil_l = 1, 0
    while value < target:
        value *= w
        ceil_l += 1
    floor_l = ceil_l if value == target else ceil_l-1
    return {"radix":w,"digest_bytes":n,"floor_chains":floor_l,
            "ceil_chains":ceil_l,"floor_word_space":w**floor_l,
            "ceil_word_space":value,"digest_word_space":target}


@lru_cache(maxsize=None)
def wots_words(w: int, l: int, target: int) -> int:
    """Inclusion/exclusion coefficient of (1+x+...+x^(w-1))^l."""
    if w < 2 or l < 1 or target < 0 or target > l * (w - 1):
        return 0
    return sum((-1) ** j * comb(l, j) * comb(target - j*w + l-1, l-1)
               for j in range(min(l, target // w) + 1))


@lru_cache(maxsize=None)
def frontier_counts(t: int, kcap: int, mcap: int) -> dict[tuple[int, int], int]:
    """Count k-subsets by Octopus authentication frontier size in a left-filled tree.

    An empty child contributes one sibling when its peer contains selections.
    The split is the pinned PORS-FP left-filled geometry, recursively applied.
    """
    if t < 1 or kcap < 0 or mcap < 0:
        raise ValueError("bad Octopus geometry")
    if t == 1:
        return {(0, 0): 1, (1, 0): 1} if kcap else {(0, 0): 1}
    e = (t - 1).bit_length()
    left = min(1 << (e-1), t - (1 << (e-2))) if e >= 2 else 1
    right = t - left
    a = frontier_counts(left, min(kcap, left), mcap)
    b = frontier_counts(right, min(kcap, right), mcap)
    out: dict[tuple[int, int], int] = {}
    for (ka, ma), ca in a.items():
        for (kb, mb), cb in b.items():
            kk = ka + kb
            mm = ma + mb + (1 if (ka == 0) != (kb == 0) else 0)
            if kk <= kcap and mm <= mcap:
                key = (kk, mm)
                out[key] = out.get(key, 0) + ca * cb
    return out


@lru_cache(maxsize=None)
def octopus_cdf(k: int, a: int, cutoff: int) -> tuple[int, ...]:
    t = k << a
    histogram = frontier_counts(t, k, cutoff)
    cumulative = [0]
    for m in range(cutoff + 1):
        cumulative.append(cumulative[-1] + histogram.get((k, m), 0))
    return tuple(cumulative[1:])


def octopus_attempts(k: int, a: int, mmax: int) -> tuple[int, int, int]:
    cutoff = max(0, (k-1)*a - ceildiv(350, 16) + 19, mmax)
    favorable = octopus_cdf(k, a, cutoff)[mmax]
    if favorable == 0:
        raise ValueError("Octopus threshold has zero accepted subsets")
    total = comb(k << a, k)
    return ceildiv(total, favorable), favorable, total


def derive_mmax(u, l, w, wots_work, d, k, a):
    """Pinned 20-step chooser with exact ceilings and an integer gas ratio."""
    def keccak(size):
        return 30 + 6*ceildiv(size, 32)

    leaves = 1 << a
    t = k * leaves
    prf, th1, th2, th1c = map(keccak, (44, 44, 60, 48))
    message = keccak(96) + keccak(84)
    xmss_leaves = 1 << u
    merkle = xmss_leaves*(l*prf + l*(w-1)*th1 + keccak(28+16*l)) + (xmss_leaves-1)*th2
    hyper = d*merkle + wots_work*th1c
    fors = ((k-1)*(leaves*(prf+th1) + (leaves-1)*th2)
            + keccak(28+16*(k-1)) + leaves*message)
    pors_fixed = t*(prf+th1) + (t-1)*th2
    start = (k-1)*a - ceildiv(350, 16)
    cutoff = start + 19
    if cutoff < 0:
        raise ValueError("PORS chooser ends below zero")
    cdf = octopus_cdf(k, a, cutoff)
    total = comb(t, k)
    for m in range(max(0, start), cutoff + 1):
        favorable = cdf[m]
        if not favorable:
            continue
        attempts = ceildiv(total, favorable)
        passes = 100*(hyper+pors_fixed+attempts*message) < 111*(hyper+fors)
        if passes or m == cutoff:
            return m, {"first_m":start, "step":m-start+1, "fallback":not passes,
                       "pors_weighted_gas":hyper+pors_fixed+attempts*message,
                       "fors_c_weighted_gas":hyper+fors}
    raise ValueError("PORS chooser has no feasible threshold")


def _op(mode: str, action):
    with localcontext() as ctx:
        ctx.prec = 100
        ctx.rounding = mode
        return action()


def _power(base, exponent):
    # Decimal's general power operation need not be correctly rounded.
    result = Decimal(1)
    while exponent:
        if exponent & 1:
            result *= base
        exponent >>= 1
        if exponent:
            base *= base
    return result


@lru_cache(maxsize=None)
def security_interval(q: int, h: int, k: int, a: int, scheme: str, z: int = 0):
    """Directed 100-digit interval for the study's conditional occupancy risk.

    Binomial masses use a recurrence. Once the ratio declines below one, the
    remaining mass is bounded by the next mass divided by 1 - the next ratio.
    The conditional forgery factor is at most one, so this is a valid tail.
    """
    if q < 1 or h < 1 or k < 1 or a < 1 or scheme not in SCHEMES:
        raise ValueError("bad security parameters")
    H = 1 << h
    A = 1 << a
    p0lo = _op(ROUND_FLOOR, lambda: _power(Decimal(H-1) / H, q))
    p0hi = _op(ROUND_CEILING, lambda: _power(Decimal(H-1) / H, q))
    lo = hi = Decimal(0)
    tail = Decimal(1)
    miss_base_lo = _op(ROUND_FLOOR, lambda: Decimal(A-1) / A)
    miss_base_hi = _op(ROUND_CEILING, lambda: Decimal(A-1) / A)
    miss_lo = miss_hi = Decimal(1)
    for r in range(1, min(q, 20000) + 1):
        ratio_num, ratio_den = q-r+1, r*(H-1)
        p0lo = _op(ROUND_FLOOR, lambda: p0lo * ratio_num / ratio_den)
        p0hi = _op(ROUND_CEILING, lambda: p0hi * ratio_num / ratio_den)
        if scheme == "W+C_P+FP":
            num, den = comb(min(r*k, k*A), k), comb(k*A, k)
            f_lo = _op(ROUND_FLOOR, lambda: Decimal(num) / den)
            f_hi = _op(ROUND_CEILING, lambda: Decimal(num) / den)
        else:
            m = k-1 if scheme == "W+C_F+C" else k
            miss_lo = _op(ROUND_FLOOR, lambda: miss_lo * miss_base_lo)
            miss_hi = _op(ROUND_CEILING, lambda: miss_hi * miss_base_hi)
            f_lo = _op(ROUND_FLOOR, lambda: _power(1-miss_hi, m) / (1 << z))
            f_hi = _op(ROUND_CEILING, lambda: _power(1-miss_lo, m) / (1 << z))
        lo = _op(ROUND_FLOOR, lambda: lo + p0lo * f_lo)
        hi = _op(ROUND_CEILING, lambda: hi + p0hi * f_hi)
        if r < q:
            ratio = _op(ROUND_CEILING, lambda: Decimal(q-r) / ((r+1)*(H-1)))
            if ratio < 1:
                next_mass = _op(ROUND_CEILING, lambda: p0hi * ratio)
                denominator = _op(ROUND_FLOOR, lambda: 1-ratio)
                tail = _op(ROUND_CEILING, lambda: next_mass / denominator)
                if tail < TAIL_TARGET:
                    break
    else:
        if r == q:
            tail = Decimal(0)
        else:
            return {"verdict":"unresolved","lower":str(lo),"upper":None,
                    "tail_upper":None,"terms":r,"precision_digits":100,
                    "reason":"20,000-term computation cap before a certified tail"}
    hi = _op(ROUND_CEILING, lambda: hi + tail)
    if Fraction(lo) > LIMIT:
        verdict = "fail"
    elif Fraction(hi) <= LIMIT:
        verdict = "pass"
    else:
        verdict = "unresolved"
    return {"verdict": verdict, "lower": str(lo), "upper": str(hi),
            "tail_upper": str(tail), "terms": r, "precision_digits": 100}


def gas(B: int, H: int) -> int:
    """EIP-7623 model with exact decimal coefficients and ties to even."""
    quotient, remainder = divmod(36117580 + 194204*H, 1000)
    compute = quotient + int(remainder > 500 or (remainder == 500 and quotient % 2))
    return max(16*B + compute, 40*B)


def within_limits(signing, verifier):
    return signing <= SIGNING_LIMIT and verifier <= VERIFIER_LIMIT



def evaluate(p: dict) -> dict:
    required = ("scheme", "n", "h", "d", "k", "a", "w", "l", "S_wn", "q_s")
    for field in required:
        if field not in p:
            raise ValueError(f"missing {field}")
    scheme = p["scheme"]
    if scheme not in SCHEMES:
        raise ValueError("unsupported scheme")
    n,h,d,k,a,w,l,S,q = (p[x] for x in ("n","h","d","k","a","w","l","S_wn","q_s"))
    z = p.get("z", 0)
    if not all(type(v) is int for v in (n,h,d,k,a,w,l,S,q,z)):
        raise ValueError("parameters must be integers")
    if n != 16 or h < 1 or d < 1 or h % d or a < 1 or k < (2 if scheme == "W+C_F+C" else 1) or w < 2 or l < 1 or not 1 <= q <= 1_048_576:
        raise ValueError("outside supported study domain")
    chain_audit = chain_length_audit(w,n)
    if l < chain_audit["ceil_chains"]:
        raise ValueError("WOTS word space has fewer than 2^128 words")
    if scheme == "W+C_F+C":
        if z != a:
            raise ValueError("FORS+C requires z = a")
    elif z != 0:
        raise ValueError("z applies only to FORS+C")
    nu = wots_words(w,l,S)
    if nu == 0:
        raise ValueError("target sum has no WOTS encodings")
    u = h//d
    wots_attempts = ceildiv(w**l, nu)
    chooser = None
    if scheme == "W+C_P+FP":
        mmax, chooser = derive_mmax(u, l, w, d*wots_attempts, d, k, a)
        if "mmax" in p and (type(p["mmax"]) is not int or p["mmax"] != mmax):
            raise ValueError(f"mmax must match derived threshold {mmax}")
        pors_attempts, favorable, subsets = octopus_attempts(k,a,mmax)
        t = k * (1 << a)
        largest = 1 << (t.bit_length()-1)
        pors_fixed = 2*t + largest-1 + (t-largest)
        fts_bytes = 16*(k+mmax)
        fts_verify = k+mmax
        fts_sign = pors_fixed + 2*pors_attempts
    elif scheme == "W+C_F+C":
        mmax = None
        favorable = subsets = pors_attempts = None
        fts_bytes = 16*(k-1)*(a+1)
        fts_verify = (k-1)*(a+1)+1
        fts_sign = (k-1)*(3*(1 << a)-1)+1+2*(1 << z)
    else:
        mmax = None
        favorable = subsets = pors_attempts = None
        fts_bytes = 16*k*(a+1)
        fts_verify = k*(a+1)+1
        fts_sign = k*(3*(1 << a)-1)+1+2
    hyper_fixed = d*((1 << u)*(l*w+2)-1)
    sign = hyper_fixed+d*wots_attempts+fts_sign
    bytes_ = 32 + fts_bytes + d*(16*(l+u)+4)
    study_verify = 1+fts_verify+d*((w-1)*l-S+2)+h
    ledger_adjustment = int(scheme == "W+C_F+C")
    verify = study_verify+ledger_adjustment
    primary_scheme = "W+C" if scheme == "W+C_F+C" else scheme
    literal = security_interval(q,h,k,a,primary_scheme)
    track = security_interval(q,h,k,a,scheme,z) if scheme == "W+C_F+C" else None
    verdicts = {literal["verdict"], track["verdict"] if track else "pass"}
    verdict = "fail" if "fail" in verdicts else "unresolved" if "unresolved" in verdicts else "pass"
    risk = {"verdict":verdict, "literal":literal, "track":track,
            "literal_model":"clipped_hypergeometric" if scheme == "W+C_P+FP" else "full_k_fors",
            "track_model":"forced_zero_k_minus_one" if track else None}

    components = {"randomness_bytes":32, "fts_bytes":fts_bytes,
                  "hypertree_bytes":d*(16*(l+u)+4), "fts_verify_hashes":fts_verify,
                  "hypertree_verify_hashes":d*((w-1)*l-S+2)+h,
                  "message_verify_hashes":1, "study_verifier_hashes":study_verify,
                  "ledger_hash_adjustment":ledger_adjustment,
                  "hypertree_fixed_signing_hashes":hyper_fixed,
                  "wots_words":nu, "wots_attempts_per_layer":wots_attempts,
                  "chain_length_audit":chain_audit,
                  "wots_search_hashes":d*wots_attempts,
                  "fts_signing_hashes":fts_sign,
                  "octopus_attempts":pors_attempts, "mmax_chooser":chooser,
                  "octopus_favorable_subsets":favorable,
                  "octopus_total_subsets":subsets}
    admissible = (within_limits(sign, verify) and risk["verdict"] == "pass")
    return {"parameters": {**{x:p[x] for x in required}, "z":z, "mmax":mmax},
            "tuple": [bytes_,verify,gas(bytes_,verify),sign,q],
            "components":components,"security":risk,
            "within_box":admissible,
            "caps":{"signing":sign<=SIGNING_LIMIT,"verifier":verify<=VERIFIER_LIMIT,
                    "predicate":risk["verdict"]=="pass"}}
