// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

pub mod dcgm;

pub const EVAL_ENGINE_ID: &str = "cem-eval/1";
pub const UNIT_DEF_ID: &str = "cem-unit/1";
pub const SUPPORTED_PROFILE: &str = "h100-sxm-8x-dedicated";
pub const SUPPORTED_MODEL: &str = "NVIDIA H100 80GB HBM3";

pub const MANDATORY_LIMITATIONS: [&str; 4] = [
    "CEM records what an environment observed and compares that with configured expectations. It does not certify what a provider delivered.",
    "Unobserved means required evidence was missing; unobserved never counts as matched and never triggers a payment or penalty on its own.",
    "Potential discrepancy is an observation mismatch, not a legal breach verdict; contracts map statuses to consequences explicitly.",
    "Guest-observed evidence cannot exclude host or hypervisor falsification; settlement triggers must declare accepted source classes.",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvalStatus {
    Matched,
    PotentialDiscrepancy,
    Unobserved,
    Indeterminate,
}

impl EvalStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::PotentialDiscrepancy => "potential_discrepancy",
            Self::Unobserved => "unobserved",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceClass {
    Derived,
    GuestObserved,
    ExternallyObserved,
    CoSigned,
    HardwareAttested,
}

impl SourceClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Derived => "derived",
            Self::GuestObserved => "guest-observed",
            Self::ExternallyObserved => "externally-observed",
            Self::CoSigned => "co-signed",
            Self::HardwareAttested => "hardware-attested",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectationKind {
    GpuCountEq { count: u64 },
    GpuModelEq,
    NoMig,
    NoXid,
    NoEccDbeGrowth,
    SmClockBusyMedian,
    PowerLimit,
    FbTotal,
    HeartbeatCoverage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectationResult {
    pub id: String,
    pub kind: ExpectationKind,
    pub status: EvalStatus,
    pub source_classes: Vec<SourceClass>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitQuantities {
    pub matched: u64,
    pub potential_discrepancy: u64,
    pub indeterminate: u64,
    pub unobserved: u64,
}

impl UnitQuantities {
    pub const fn total(self) -> u64 {
        self.matched
            .saturating_add(self.potential_discrepancy)
            .saturating_add(self.indeterminate)
            .saturating_add(self.unobserved)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitRecord {
    pub unit_def: &'static str,
    pub profile_id: String,
    pub delivery_set: Vec<String>,
    pub gpus_per_node: u64,
    pub nodes: u64,
    pub window_seconds: u64,
    pub nominal_gpu_seconds: u64,
    pub status: EvalStatus,
    pub quantities: UnitQuantities,
    pub source_classes: Vec<SourceClass>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CemError {
    UnsupportedProfile(String),
    ZeroWindowLength,
    ZeroNodes,
    ZeroGpusPerNode,
    EmptyDeliverySet,
    MissingExpectation(String),
    DuplicateExpectation(String),
    GpuCountExpectationCount { found: usize },
    ArithmeticOverflow,
    UnobservedCannotSettleAlone,
    EmptySourceClasses,
    UnacceptedSourceClass(SourceClass),
    ChallengeWindowOpen { now_epoch: u64, finality_epoch: u64 },
    DiscrepancyWithoutExplicitMapping,
}

pub fn evaluate_profile_compatibility(
    profile_id: &str,
    observed_model: Option<&str>,
    model_conflict: bool,
) -> EvalStatus {
    if profile_id != SUPPORTED_PROFILE || model_conflict {
        return EvalStatus::Indeterminate;
    }
    match observed_model {
        None => EvalStatus::Unobserved,
        Some(m) if m == SUPPORTED_MODEL => EvalStatus::Matched,
        Some(_) => EvalStatus::PotentialDiscrepancy,
    }
}

pub fn aggregate_window_status(statuses: &[EvalStatus]) -> EvalStatus {
    let mut has_indet = false;
    let mut has_unobs = false;
    for &s in statuses {
        match s {
            EvalStatus::PotentialDiscrepancy => return EvalStatus::PotentialDiscrepancy,
            EvalStatus::Indeterminate => has_indet = true,
            EvalStatus::Unobserved => has_unobs = true,
            EvalStatus::Matched => {}
        }
    }
    if has_indet {
        EvalStatus::Indeterminate
    } else if has_unobs {
        EvalStatus::Unobserved
    } else {
        EvalStatus::Matched
    }
}

pub fn derive_settlement_unit(
    profile_id: &str,
    nodes: u64,
    window_seconds: u64,
    delivery_set_input: &[&str],
    results: &[ExpectationResult],
) -> Result<UnitRecord, CemError> {
    if profile_id != SUPPORTED_PROFILE {
        return Err(CemError::UnsupportedProfile(profile_id.to_string()));
    }
    if nodes == 0 {
        return Err(CemError::ZeroNodes);
    }
    if window_seconds == 0 {
        return Err(CemError::ZeroWindowLength);
    }
    if delivery_set_input.is_empty() {
        return Err(CemError::EmptyDeliverySet);
    }

    let mut delivery_set: Vec<String> = delivery_set_input.iter().map(|s| (*s).to_string()).collect();
    delivery_set.sort();
    delivery_set.dedup();

    let mut by_id: BTreeMap<&str, &ExpectationResult> = BTreeMap::new();
    for r in results {
        if by_id.insert(r.id.as_str(), r).is_some() {
            return Err(CemError::DuplicateExpectation(r.id.clone()));
        }
    }

    let mut gpu_count_vals = Vec::new();
    let mut statuses = Vec::with_capacity(delivery_set.len());
    let mut classes = BTreeSet::new();

    for exp_id in &delivery_set {
        let rec = by_id
            .get(exp_id.as_str())
            .ok_or_else(|| CemError::MissingExpectation(exp_id.clone()))?;
        if let ExpectationKind::GpuCountEq { count } = rec.kind {
            gpu_count_vals.push(count);
        }
        statuses.push(rec.status);
        for &sc in &rec.source_classes {
            classes.insert(sc);
        }
    }

    if gpu_count_vals.len() != 1 {
        return Err(CemError::GpuCountExpectationCount {
            found: gpu_count_vals.len(),
        });
    }
    let gpus_per_node = gpu_count_vals[0];
    if gpus_per_node == 0 {
        return Err(CemError::ZeroGpusPerNode);
    }
    let nominal_gpu_seconds = gpus_per_node
        .checked_mul(nodes)
        .and_then(|v| v.checked_mul(window_seconds))
        .ok_or(CemError::ArithmeticOverflow)?;

    let status = aggregate_window_status(&statuses);
    let quantities = match status {
        EvalStatus::Matched => UnitQuantities {
            matched: nominal_gpu_seconds,
            potential_discrepancy: 0,
            indeterminate: 0,
            unobserved: 0,
        },
        EvalStatus::PotentialDiscrepancy => UnitQuantities {
            matched: 0,
            potential_discrepancy: nominal_gpu_seconds,
            indeterminate: 0,
            unobserved: 0,
        },
        EvalStatus::Indeterminate => UnitQuantities {
            matched: 0,
            potential_discrepancy: 0,
            indeterminate: nominal_gpu_seconds,
            unobserved: 0,
        },
        EvalStatus::Unobserved => UnitQuantities {
            matched: 0,
            potential_discrepancy: 0,
            indeterminate: 0,
            unobserved: nominal_gpu_seconds,
        },
    };

    Ok(UnitRecord {
        unit_def: UNIT_DEF_ID,
        profile_id: profile_id.to_string(),
        delivery_set,
        gpus_per_node,
        nodes,
        window_seconds,
        nominal_gpu_seconds,
        status,
        quantities,
        source_classes: classes.into_iter().collect(),
    })
}

#[derive(Clone, Debug)]
pub struct SettlementTrigger {
    pub accepted_source_classes: BTreeSet<SourceClass>,
    pub challenge_window_secs: u64,
    pub explicit_discrepancy_remedy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementAction {
    ReleaseMatchedPayment { gpu_seconds: u64 },
    ApplyMappedDiscrepancyRemedy { gpu_seconds: u64 },
    HoldNoSettlement,
}

pub fn evaluate_settlement_trigger(
    unit: &UnitRecord,
    trigger: &SettlementTrigger,
    window_end_epoch: u64,
    now_epoch: u64,
    independent_external_cause_proof: bool,
) -> Result<SettlementAction, CemError> {
    let finality_epoch = window_end_epoch
        .checked_add(trigger.challenge_window_secs)
        .ok_or(CemError::ArithmeticOverflow)?;
    if now_epoch < finality_epoch {
        return Err(CemError::ChallengeWindowOpen {
            now_epoch,
            finality_epoch,
        });
    }

    if unit.source_classes.is_empty() {
        return Err(CemError::EmptySourceClasses);
    }
    for &sc in &unit.source_classes {
        if !trigger.accepted_source_classes.contains(&sc) {
            return Err(CemError::UnacceptedSourceClass(sc));
        }
    }

    match unit.status {
        EvalStatus::Matched => Ok(SettlementAction::ReleaseMatchedPayment {
            gpu_seconds: unit.quantities.matched,
        }),
        EvalStatus::PotentialDiscrepancy => {
            if trigger.explicit_discrepancy_remedy {
                Ok(SettlementAction::ApplyMappedDiscrepancyRemedy {
                    gpu_seconds: unit.quantities.potential_discrepancy,
                })
            } else {
                Err(CemError::DiscrepancyWithoutExplicitMapping)
            }
        }
        EvalStatus::Unobserved => {
            if independent_external_cause_proof {
                Ok(SettlementAction::HoldNoSettlement)
            } else {
                Err(CemError::UnobservedCannotSettleAlone)
            }
        }
        EvalStatus::Indeterminate => Ok(SettlementAction::HoldNoSettlement),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_results(override_status: Option<(&str, EvalStatus)>, src: SourceClass) -> Vec<ExpectationResult> {
        let mut items = vec![
            ExpectationResult {
                id: "gpu-count".into(),
                kind: ExpectationKind::GpuCountEq { count: 8 },
                status: EvalStatus::Matched,
                source_classes: vec![src],
            },
            ExpectationResult {
                id: "gpu-model".into(),
                kind: ExpectationKind::GpuModelEq,
                status: EvalStatus::Matched,
                source_classes: vec![src],
            },
            ExpectationResult {
                id: "sm-clock-busy".into(),
                kind: ExpectationKind::SmClockBusyMedian,
                status: EvalStatus::Matched,
                source_classes: vec![SourceClass::Derived, src],
            },
        ];
        if let Some((target, st)) = override_status {
            for item in &mut items {
                if item.id == target {
                    item.status = st;
                }
            }
        }
        items
    }

    #[test]
    fn hourly_8xh100_matched_allocates_exact_28800_gpu_seconds() {
        let res = sample_results(None, SourceClass::HardwareAttested);
        let unit = derive_settlement_unit(
            SUPPORTED_PROFILE,
            1,
            3600,
            &["sm-clock-busy", "gpu-count", "gpu-model"],
            &res,
        )
        .unwrap();

        assert_eq!(unit.nominal_gpu_seconds, 28_800);
        assert_eq!(unit.status, EvalStatus::Matched);
        assert_eq!(unit.quantities.matched, 28_800);
        assert_eq!(unit.quantities.total(), 28_800);
        assert_eq!(unit.delivery_set, vec!["gpu-count", "gpu-model", "sm-clock-busy"]);
    }

    #[test]
    fn window_status_priority_and_unobserved_settlement_ban() {
        let res = sample_results(Some(("sm-clock-busy", EvalStatus::Unobserved)), SourceClass::HardwareAttested);
        let unit = derive_settlement_unit(
            SUPPORTED_PROFILE,
            1,
            3600,
            &["gpu-count", "gpu-model", "sm-clock-busy"],
            &res,
        )
        .unwrap();
        assert_eq!(unit.status, EvalStatus::Unobserved);
        assert_eq!(unit.quantities.unobserved, 28_800);
        assert_eq!(unit.quantities.matched, 0);

        let trigger = SettlementTrigger {
            accepted_source_classes: BTreeSet::from([SourceClass::Derived, SourceClass::HardwareAttested]),
            challenge_window_secs: 600,
            explicit_discrepancy_remedy: true,
        };
        assert_eq!(
            evaluate_settlement_trigger(&unit, &trigger, 10_000, 10_599, false),
            Err(CemError::ChallengeWindowOpen {
                now_epoch: 10_599,
                finality_epoch: 10_600,
            })
        );
        assert_eq!(
            evaluate_settlement_trigger(&unit, &trigger, 10_000, 10_600, false),
            Err(CemError::UnobservedCannotSettleAlone)
        );
    }

    #[test]
    fn guest_observed_rejected_when_trigger_requires_hardware_attestation() {
        let res = sample_results(None, SourceClass::GuestObserved);
        let unit = derive_settlement_unit(
            SUPPORTED_PROFILE,
            1,
            3600,
            &["gpu-count", "gpu-model", "sm-clock-busy"],
            &res,
        )
        .unwrap();

        let trigger = SettlementTrigger {
            accepted_source_classes: BTreeSet::from([SourceClass::Derived, SourceClass::HardwareAttested]),
            challenge_window_secs: 600,
            explicit_discrepancy_remedy: false,
        };
        assert_eq!(
            evaluate_settlement_trigger(&unit, &trigger, 10_000, 10_600, false),
            Err(CemError::UnacceptedSourceClass(SourceClass::GuestObserved))
        );
    }

    #[test]
    fn profile_compatibility_fails_closed_on_unsupported_hardware() {
        assert_eq!(
            evaluate_profile_compatibility(SUPPORTED_PROFILE, Some(SUPPORTED_MODEL), false),
            EvalStatus::Matched
        );
        assert_eq!(
            evaluate_profile_compatibility("b200-8x", Some("NVIDIA B200"), false),
            EvalStatus::Indeterminate
        );
        assert_eq!(
            evaluate_profile_compatibility(SUPPORTED_PROFILE, None, false),
            EvalStatus::Unobserved
        );
    }

    #[test]
    fn duplicate_expectations_zero_gpus_overflow_and_empty_sources_fail_closed() {
        let mut dup = sample_results(None, SourceClass::HardwareAttested);
        dup.push(ExpectationResult {
            id: "gpu-model".into(),
            kind: ExpectationKind::GpuModelEq,
            status: EvalStatus::PotentialDiscrepancy,
            source_classes: vec![SourceClass::HardwareAttested],
        });
        assert_eq!(
            derive_settlement_unit(SUPPORTED_PROFILE, 1, 3600, &["gpu-count", "gpu-model"], &dup),
            Err(CemError::DuplicateExpectation("gpu-model".into()))
        );

        let zero_gpus = vec![ExpectationResult {
            id: "gpu-count".into(),
            kind: ExpectationKind::GpuCountEq { count: 0 },
            status: EvalStatus::Matched,
            source_classes: vec![SourceClass::HardwareAttested],
        }];
        assert_eq!(
            derive_settlement_unit(SUPPORTED_PROFILE, 1, 3600, &["gpu-count"], &zero_gpus),
            Err(CemError::ZeroGpusPerNode)
        );

        let ok_res = sample_results(None, SourceClass::HardwareAttested);
        assert_eq!(
            derive_settlement_unit(SUPPORTED_PROFILE, 1, u64::MAX, &["gpu-count"], &ok_res),
            Err(CemError::ArithmeticOverflow)
        );

        let no_src = vec![ExpectationResult {
            id: "gpu-count".into(),
            kind: ExpectationKind::GpuCountEq { count: 8 },
            status: EvalStatus::Matched,
            source_classes: vec![],
        }];
        let unit = derive_settlement_unit(SUPPORTED_PROFILE, 1, 3600, &["gpu-count"], &no_src).unwrap();
        let trigger = SettlementTrigger {
            accepted_source_classes: BTreeSet::from([SourceClass::HardwareAttested]),
            challenge_window_secs: 600,
            explicit_discrepancy_remedy: false,
        };
        assert_eq!(
            evaluate_settlement_trigger(&unit, &trigger, 10_000, 10_600, false),
            Err(CemError::EmptySourceClasses)
        );
        assert_eq!(
            evaluate_settlement_trigger(&unit, &trigger, u64::MAX - 10, u64::MAX, false),
            Err(CemError::ArithmeticOverflow)
        );
    }
}
