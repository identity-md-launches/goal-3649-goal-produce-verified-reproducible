/- Draft arithmetic witness for the canonical q16 gas minimum.
   The Python replay certifies both occupancy bounds and computes the WOTS count. -/

namespace SphincsSearch.Canonical

def n : Nat := 16
def h : Nat := 14
def d : Nat := 1
def k : Nat := 9
def a : Nat := 17
def z : Nat := a
def w : Nat := 4
def l : Nat := 64
def target : Nat := 136
def q : Nat := 2^16
def nu : Nat := 525383106245850521279925034828424

def sigBytes : Nat :=
  32 + n * (k-1) * (a+1) + d * (n * (l+h/d) + 4)

def studyHashes : Nat :=
  1 + ((k-1)*(a+1)+1) + d*((w-1)*l-target+2) + h

def ledgerHashes : Nat := studyHashes + 1

def signingHashes : Nat :=
  d * (2^(h/d)*(l*w+2)-1) + d * ((w^l+nu-1)/nu) +
    ((k-1)*(3*2^a-1)+1+2*2^z)

def roundEvenMilli (x : Nat) : Nat :=
  let quotient := x / 1000
  let remainder := x % 1000
  if remainder < 500 then quotient
  else if remainder > 500 then quotient + 1
  else quotient + quotient % 2

def totalGas : Nat :=
  max (16*sigBytes + roundEvenMilli (36117580 + 194204*ledgerHashes)) (40*sigBytes)

theorem arithmeticWitness :
    (sigBytes, ledgerHashes, totalGas, signingHashes, q) =
      (3588, 219, 143520, 8282621, 65536) ∧
    studyHashes = 218 ∧ d ∣ h ∧
    signingHashes ≤ 10000000 ∧ ledgerHashes ≤ 450 ∧ totalGas < 148750 := by
  decide

end SphincsSearch.Canonical
