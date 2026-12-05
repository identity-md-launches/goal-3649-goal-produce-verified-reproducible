/- Draft Lean 4 arithmetic witness for the bounded search's q_s = 2^16 gas result.
   This file is not a proof of the conditional security inequality or of the
   inclusion-exclusion WOTS count. Those remain explicit proof obligations.
   The Python search recomputes both before accepting the candidate. -/
import Mathlib

namespace SphincsSearch

def witnessNu : Nat := 88417536365958119350130599841408
def witnessBytes : Nat := 32 + 16 * (9 * (16 + 1)) + (16 * (32 + 13) + 4)
def witnessHashes : Nat :=
  1 + (9 * (16 + 1) + 1) + ((16 - 1) * 32 - 359 + 2) + 13 + 1
def witnessSigning : Nat :=
  (2^13 * (32 * 16 + 2) - 1) +
  ((16^32 + witnessNu - 1) / witnessNu) +
  (9 * (3 * 2^16 - 1) + 1 + 2 * 2^16)
def roundEvenMilli (x : Nat) : Nat :=
  let q := x / 1000
  let r := x % 1000
  if 2 * r < 1000 then q
  else if 2 * r > 1000 then q + 1
  else if q % 2 = 0 then q else q + 1
def witnessGas : Nat :=
  max (16 * witnessBytes + roundEvenMilli (36117580 + 194204 * witnessHashes))
      (40 * witnessBytes)

theorem arithmeticWitness :
    witnessBytes = 3204 ∧ witnessHashes = 292 ∧
    witnessGas = 144089 ∧ witnessSigning = 9959808 ∧
    witnessSigning ≤ 10000000 ∧ witnessHashes ≤ 450 ∧
    witnessGas < 148750 := by
  decide +kernel

end SphincsSearch
