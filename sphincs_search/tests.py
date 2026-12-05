"""Independent small-domain checks for the exact combinatorics and interval bounds."""
import itertools
import unittest
from decimal import Decimal
from fractions import Fraction
from math import comb

from model import frontier_counts, octopus_attempts, security_interval, wots_words, gas, chain_length_audit, derive_mmax, evaluate
from search import search, load_json, HERE, enumerate_manifest


def brute_frontier(t, selected):
    def rec(start, size):
        present = any(start <= x < start + size for x in selected)
        if size == 1:
            return present, 0
        e = (size - 1).bit_length()
        left = min(1 << (e-1), size - (1 << (e-2))) if e >= 2 else 1
        a, ma = rec(start,left)
        b, mb = rec(start+left,size-left)
        return present, ma+mb+int(a != b)
    return rec(0,t)[1]


def exact_risk(q,h,k,a,scheme,z=0):
    H, A = 1 << h, 1 << a
    result = Fraction(0)
    for r in range(1,q+1):
        mass = Fraction(comb(q,r)*(H-1)**(q-r),H**q)
        if scheme == "W+C_P+FP":
            forge = Fraction(comb(min(r*k,k*A),k),comb(k*A,k))
        else:
            m = k-1 if scheme == "W+C_F+C" else k
            forge = ((1-Fraction(A-1,A)**r)**m) / (1 << z)
        result += mass*forge
    return result


class ModelTests(unittest.TestCase):
    def test_octopus_small_exhaustive(self):
        for t in range(2,9):
            for k in range(1,min(4,t)+1):
                counted = frontier_counts(t,k,32)
                direct = {}
                for chosen in itertools.combinations(range(t),k):
                    m = brute_frontier(t,chosen)
                    direct[m] = direct.get(m,0)+1
                self.assertEqual({m:v for (kk,m),v in counted.items() if kk==k},direct)
                self.assertEqual(sum(direct.values()),comb(t,k))

    def test_octopus_attempts_small(self):
        attempts,good,total = octopus_attempts(2,2,3)
        self.assertEqual(total,comb(8,2))
        self.assertEqual(attempts,(total+good-1)//good)

    def test_wots_dp_small(self):
        for w,l in ((2,5),(3,4),(4,3)):
            for target in range(l*(w-1)+1):
                direct = sum(sum(x)==target for x in itertools.product(range(w),repeat=l))
                self.assertEqual(wots_words(w,l,target),direct)

    def test_exact_chain_length_boundary(self):
        audit = chain_length_audit(8)
        self.assertEqual((audit["floor_chains"],audit["ceil_chains"]),(42,43))
        self.assertLess(audit["floor_word_space"],audit["digest_word_space"])
        self.assertGreater(audit["ceil_word_space"],audit["digest_word_space"])
        exact = chain_length_audit(16)
        self.assertEqual((exact["floor_chains"],exact["ceil_chains"]),(32,32))

    def test_security_interval_contains_exact_small(self):
        for scheme,z in (("W+C",0),("W+C_F+C",2),("W+C_P+FP",0)):
            actual = exact_risk(12,4,3,2,scheme,z)
            bounds = security_interval(12,4,3,2,scheme,z)
            self.assertLessEqual(Fraction(Decimal(bounds["lower"])),actual)
            self.assertGreaterEqual(Fraction(Decimal(bounds["upper"])),actual)

    def test_gas_round_and_floor(self):
        self.assertEqual(gas(0,230),80784)
        self.assertEqual(gas(0,480),129336)
        self.assertEqual(gas(4000,0),160000)

    def test_mmax_tracks_wots_sum(self):
        params = load_json(str(HERE / "baselines.json"))["cases"][0]["parameters"].copy()
        self.assertEqual(evaluate(params)["parameters"]["mmax"], 83)
        params["S_wn"] = 360
        with self.assertRaisesRegex(ValueError, "derived threshold 82"):
            evaluate(params)
        del params["mmax"]
        self.assertEqual(evaluate(params)["parameters"]["mmax"], 82)

    def test_mmax_final_fallback(self):
        m, detail = derive_mmax(1, 32, 16, 1, 1, 3, 20)
        self.assertEqual((m, detail["step"], detail["fallback"]), (37, 20, True))
        self.assertGreaterEqual(100*detail["pors_weighted_gas"], 111*detail["fors_c_weighted_gas"])

    def test_canonical_cartesian_grid(self):
        actual = list(enumerate_manifest(load_json(str(HERE / "canonical.json"))))
        keys = ("scheme", "n", "h", "d", "k", "a", "z", "w", "l", "S_wn", "q_s")
        unique = {tuple(p[key] for key in keys) for p in actual}
        fors = [(10,16),(9,17),(8,18),(8,17),(7,18),(7,19),(9,15),(8,16)]
        pors = [(9,13),(8,16),(8,15),(9,14),(10,12),(7,18)]
        words = [(4,64,s) for s in (112,128,136,140,144,148,152)]
        words += [(16,32,s) for s in (320,335,344,350,354,356,359,360)]
        expected = {
            (scheme,16,h,d,k,a,a if scheme == "W+C_F+C" else 0,w,l,s,q)
            for scheme, pairs in (("W+C_F+C",fors),("W+C",fors),("W+C_P+FP",pors))
            for h in (13,14,20,22,24,26) for d in range(1,h+1) if h%d == 0
            for k,a in pairs for w,l,s in words for q in (65536,1048576)
        }
        self.assertEqual(len(actual), len(unique))
        self.assertEqual(unique, expected)
        self.assertTrue(all(p["q_s"] == (65536,1048576)[i%2] for i,p in enumerate(actual)))

    def test_partition_coverage(self):
        case = {"scheme":"W+C_F+C","n":16,"h":14,"d":1,"k":9,"a":17,
                "z":17,"w":4,"l":64,"S_wn":[135,136],"q_s":65536}
        manifest = {"schema":1,"cases":[case]}
        a = search(manifest,0,2)
        b = search(manifest,1,2)
        self.assertEqual(a["counts"]["enumerated"],2)
        self.assertEqual(a["counts"]["partition_assigned"],1)
        self.assertEqual(b["counts"]["partition_assigned"],1)
        self.assertFalse(a["partition"]["whole_manifest_complete"])
        self.assertFalse(b["partition"]["whole_manifest_complete"])
        self.assertEqual(a["q_verdicts"]["65536"],"INCOMPLETE")
        self.assertEqual(b["q_verdicts"]["65536"],"INCOMPLETE")
        self.assertEqual(a["minima"]["65536"]["gas"]["tuple"][1],220)
        self.assertEqual(b["minima"]["65536"]["gas"]["tuple"][1],219)


if __name__ == "__main__":
    unittest.main()
