/- SPDX-License-Identifier: Apache-2.0 -/

namespace CemSettlement

inductive EvalStatus where
  | Matched
  | PotentialDiscrepancy
  | Indeterminate
  | Unobserved
  deriving DecidableEq, Repr

structure UnitQuantities where
  matched              : Nat
  potentialDiscrepancy : Nat
  indeterminate        : Nat
  unobserved           : Nat
  deriving DecidableEq, Repr

def UnitQuantities.total (q : UnitQuantities) : Nat :=
  q.matched + q.potentialDiscrepancy + q.indeterminate + q.unobserved

def aggregateStatus (xs : List EvalStatus) : EvalStatus :=
  if xs.contains EvalStatus.PotentialDiscrepancy then EvalStatus.PotentialDiscrepancy
  else if xs.contains EvalStatus.Indeterminate then EvalStatus.Indeterminate
  else if xs.contains EvalStatus.Unobserved then EvalStatus.Unobserved
  else EvalStatus.Matched

def allocateAtomic (nominal : Nat) (st : EvalStatus) : UnitQuantities :=
  match st with
  | .Matched              => { matched := nominal, potentialDiscrepancy := 0, indeterminate := 0, unobserved := 0 }
  | .PotentialDiscrepancy => { matched := 0, potentialDiscrepancy := nominal, indeterminate := 0, unobserved := 0 }
  | .Indeterminate        => { matched := 0, potentialDiscrepancy := 0, indeterminate := nominal, unobserved := 0 }
  | .Unobserved           => { matched := 0, potentialDiscrepancy := 0, indeterminate := 0, unobserved := nominal }

inductive SettlementOutcome where
  | PayMatched (gpuSeconds : Nat)
  | DiscrepancyRemedy (gpuSeconds : Nat)
  | HoldOrReject
  deriving DecidableEq, Repr

def evaluateSettlement
    (st : EvalStatus)
    (nominal : Nat)
    (sourcesAccepted : Bool)
    (windowEnd challengeSecs nowEpoch : Nat)
    (explicitDiscrepancyOptIn : Bool) : SettlementOutcome :=
  if !sourcesAccepted || decide (nowEpoch < windowEnd + challengeSecs) then
    SettlementOutcome.HoldOrReject
  else
    match st with
    | .Matched => SettlementOutcome.PayMatched nominal
    | .PotentialDiscrepancy =>
        if explicitDiscrepancyOptIn then SettlementOutcome.DiscrepancyRemedy nominal
        else SettlementOutcome.HoldOrReject
    | .Unobserved => SettlementOutcome.HoldOrReject
    | .Indeterminate => SettlementOutcome.HoldOrReject

theorem allocateAtomic_conserves_nominal (nominal : Nat) (st : EvalStatus) :
    (allocateAtomic nominal st).total = nominal := by
  cases st <;> simp [allocateAtomic, UnitQuantities.total]

theorem unobserved_allocates_zero_matched (nominal : Nat) :
    (allocateAtomic nominal EvalStatus.Unobserved).matched = 0 := rfl

theorem discrepancy_dominates_aggregate (xs : List EvalStatus)
    (h : xs.contains EvalStatus.PotentialDiscrepancy = true) :
    aggregateStatus xs = EvalStatus.PotentialDiscrepancy := by
  unfold aggregateStatus
  rw [h]
  rfl

theorem unobserved_never_pays_or_penalizes
    (nominal windowEnd challengeSecs nowEpoch : Nat)
    (sourcesAccepted explicitOptIn : Bool) :
    evaluateSettlement EvalStatus.Unobserved nominal sourcesAccepted
      windowEnd challengeSecs nowEpoch explicitOptIn = SettlementOutcome.HoldOrReject := by
  unfold evaluateSettlement
  split <;> rfl

theorem discrepancy_requires_explicit_opt_in
    (nominal windowEnd challengeSecs nowEpoch : Nat)
    (sourcesAccepted : Bool) :
    evaluateSettlement EvalStatus.PotentialDiscrepancy nominal sourcesAccepted
      windowEnd challengeSecs nowEpoch false = SettlementOutcome.HoldOrReject := by
  unfold evaluateSettlement
  split <;> rfl

theorem unaccepted_source_fails_closed
    (st : EvalStatus) (nominal windowEnd challengeSecs nowEpoch : Nat)
    (explicitOptIn : Bool) :
    evaluateSettlement st nominal false windowEnd challengeSecs nowEpoch explicitOptIn =
      SettlementOutcome.HoldOrReject := by
  simp [evaluateSettlement]

theorem challenge_window_blocks_early_finality
    (st : EvalStatus) (nominal windowEnd challengeSecs nowEpoch : Nat)
    (sourcesAccepted explicitOptIn : Bool)
    (hearly : nowEpoch < windowEnd + challengeSecs) :
    evaluateSettlement st nominal sourcesAccepted windowEnd challengeSecs nowEpoch explicitOptIn =
      SettlementOutcome.HoldOrReject := by
  unfold evaluateSettlement
  have ht : decide (nowEpoch < windowEnd + challengeSecs) = true := by
    simp [hearly]
  simp [ht]

end CemSettlement
