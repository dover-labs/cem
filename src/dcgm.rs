// SPDX-License-Identifier: Apache-2.0

use crate::{
    derive_settlement_unit, evaluate_profile_compatibility, CemError, EvalStatus, ExpectationKind,
    ExpectationResult, SourceClass, UnitRecord,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GpuSlotSample {
    pub gpu_index: u32,
    pub model_name: Option<String>,
    pub model_conflict: bool,
    pub mig_enabled: Option<bool>,
    pub xid_errors: Option<u64>,
    pub ecc_dbe_total: Option<u64>,
    pub sm_clock_mhz: Option<u64>,
    pub gpu_util_pct: Option<u64>,
    pub power_limit_watts: Option<u64>,
    pub fb_total_mib: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScrapeSlot {
    pub slot_index: usize,
    pub gpus: BTreeMap<u32, GpuSlotSample>,
}

#[derive(Clone, Debug)]
pub struct H100ProfileThresholds {
    pub expected_gpus: u64,
    pub min_busy_sm_clock_mhz: u64,
    pub busy_util_threshold_pct: u64,
    pub min_power_limit_watts: u64,
    pub min_fb_total_mib: u64,
    pub min_heartbeat_coverage_pct: u64,
}

impl Default for H100ProfileThresholds {
    fn default() -> Self {
        Self {
            expected_gpus: 8,
            min_busy_sm_clock_mhz: 1500,
            busy_util_threshold_pct: 50,
            min_power_limit_watts: 650,
            min_fb_total_mib: 79_000,
            min_heartbeat_coverage_pct: 95,
        }
    }
}

fn is_valid_metric_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn is_valid_label_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn trim_ws(s: &str) -> &str {
    s.trim_start_matches([' ', '\t'])
}

fn parse_labels<'a>(labels: &'a str) -> Option<BTreeMap<&'a str, String>> {
    let mut map: BTreeMap<&'a str, String> = BTreeMap::new();
    let mut rest = trim_ws(labels);
    while !rest.is_empty() {
        let eq = rest.find('=')?;
        let key = &rest[..eq];
        if !is_valid_label_name(key) {
            return None;
        }
        let after_eq = rest[eq + 1..].strip_prefix('"')?;
        let mut val = String::new();
        let mut closed_at = None;
        let mut chars = after_eq.char_indices();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    let (_, esc) = chars.next()?;
                    match esc {
                        '\\' => val.push('\\'),
                        '"' => val.push('"'),
                        'n' => val.push('\n'),
                        _ => return None,
                    }
                }
                '"' => {
                    closed_at = Some(idx);
                    break;
                }
                _ => val.push(ch),
            }
        }
        let end_q = closed_at?;
        if map.contains_key(key) {
            return None;
        }
        map.insert(key, val);
        rest = trim_ws(&after_eq[end_q + 1..]);
        if rest.is_empty() {
            break;
        }
        rest = rest.strip_prefix(',')?;
        rest = trim_ws(rest);
    }
    Some(map)
}

fn parse_nonneg_u64(val_str: &str) -> Option<u64> {
    let s = val_str.trim();
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    if let Ok(u) = s.parse::<u64>() {
        return Some(u);
    }
    let v = s.parse::<f64>().ok()?;
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    let r = v.round();
    const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
    if r >= TWO_POW_64 {
        return None;
    }
    Some(r as u64)
}

pub fn parse_dcgm_prometheus_slot(slot_index: usize, text: &str) -> ScrapeSlot {
    let mut gpus: BTreeMap<u32, GpuSlotSample> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r').trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (metric_name, labels_str, val_str) = if let Some(brace_open) = line.find('{') {
            let mut in_quote = false;
            let mut escape = false;
            let mut brace_close = None;
            for (idx, ch) in line[brace_open + 1..].char_indices() {
                if escape {
                    escape = false;
                    continue;
                }
                if in_quote {
                    if ch == '\\' {
                        escape = true;
                    } else if ch == '"' {
                        in_quote = false;
                    }
                } else if ch == '"' {
                    in_quote = true;
                } else if ch == '}' {
                    brace_close = Some(brace_open + 1 + idx);
                    break;
                }
            }
            let Some(end_brace) = brace_close else {
                continue;
            };
            let rest = &line[end_brace + 1..];
            if !rest.starts_with([' ', '\t']) {
                continue;
            }
            let mut tokens = rest.split([' ', '\t']).filter(|t| !t.is_empty());
            let Some(v_tok) = tokens.next() else {
                continue;
            };
            // Optional trailing timestamp is allowed; more than 2 tokens is invalid.
            let _ts_opt = tokens.next();
            if tokens.next().is_some() {
                continue;
            }
            (&line[..brace_open], &line[brace_open + 1..end_brace], v_tok)
        } else {
            let mut tokens = line.split([' ', '\t']).filter(|t| !t.is_empty());
            let Some(m_tok) = tokens.next() else {
                continue;
            };
            let Some(v_tok) = tokens.next() else {
                continue;
            };
            let _ts_opt = tokens.next();
            if tokens.next().is_some() {
                continue;
            }
            (m_tok, "", v_tok)
        };

        if !is_valid_metric_name(metric_name) {
            continue;
        }
        let Some(labels) = parse_labels(labels_str) else {
            continue;
        };
        let Some(uval) = parse_nonneg_u64(val_str) else {
            continue;
        };

        let gpu_idx: u32 = match labels
            .get("gpu")
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse().ok())
        {
            Some(g) => g,
            None => continue,
        };
        let entry = gpus.entry(gpu_idx).or_insert_with(|| GpuSlotSample {
            gpu_index: gpu_idx,
            ..GpuSlotSample::default()
        });

        if let Some(model) = labels.get("modelName").filter(|s| !s.is_empty()) {
            match entry.model_name.as_deref() {
                None => entry.model_name = Some(model.clone()),
                Some(prev) if prev != model.as_str() => entry.model_conflict = true,
                Some(_) => {}
            }
        }

        match metric_name {
            "DCGM_FI_DEV_MIG_MODE" => entry.mig_enabled = Some(uval > 0),
            "DCGM_FI_DEV_XID_ERRORS" => entry.xid_errors = Some(uval),
            "DCGM_FI_DEV_ECC_DBE_VOL_TOTAL" => entry.ecc_dbe_total = Some(uval),
            "DCGM_FI_DEV_SM_CLOCK" => entry.sm_clock_mhz = Some(uval),
            "DCGM_FI_DEV_GPU_UTIL" => entry.gpu_util_pct = Some(uval),
            "DCGM_FI_DEV_POWER_MGMT_LIMIT" => entry.power_limit_watts = Some(uval),
            "DCGM_FI_DEV_FB_TOTAL" => entry.fb_total_mib = Some(uval),
            _ => {}
        }
    }

    ScrapeSlot { slot_index, gpus }
}

pub fn evaluate_dcgm_window(
    profile_id: &str,
    expected_slots: usize,
    window_seconds: u64,
    slots: &[ScrapeSlot],
    thresholds: &H100ProfileThresholds,
    source_class: SourceClass,
) -> Result<(Vec<ExpectationResult>, UnitRecord), CemError> {
    let mut observed_slots = 0usize;
    let mut gpu_count_ok = true;
    let mut models: BTreeSet<&str> = BTreeSet::new();
    let mut intra_slot_model_conflict = false;
    let mut mig_seen = false;
    let mut mig_ok = true;
    let mut xid_seen = false;
    let mut xid_ok = true;
    let mut pwr_seen = false;
    let mut pwr_ok = true;
    let mut fb_seen = false;
    let mut fb_ok = true;
    let mut first_dbe: BTreeMap<u32, u64> = BTreeMap::new();
    let mut last_dbe: BTreeMap<u32, u64> = BTreeMap::new();
    let mut dbe_decreased = false;
    let mut busy_clocks: Vec<u64> = Vec::new();

    for slot in slots {
        if slot.gpus.is_empty() {
            continue;
        }
        observed_slots += 1;
        if (slot.gpus.len() as u64) != thresholds.expected_gpus {
            gpu_count_ok = false;
        }
        for (&gid, g) in &slot.gpus {
            if let Some(m) = g.model_name.as_deref() {
                models.insert(m);
            }
            if g.model_conflict {
                intra_slot_model_conflict = true;
            }
            if let Some(m) = g.mig_enabled {
                mig_seen = true;
                if m {
                    mig_ok = false;
                }
            }
            if let Some(x) = g.xid_errors {
                xid_seen = true;
                if x != 0 {
                    xid_ok = false;
                }
            }
            if let Some(v) = g.ecc_dbe_total {
                if let Some(&prev) = last_dbe.get(&gid) {
                    if v < prev {
                        dbe_decreased = true;
                    }
                }
                first_dbe.entry(gid).or_insert(v);
                last_dbe.insert(gid, v);
            }
            if let (Some(util), Some(clk)) = (g.gpu_util_pct, g.sm_clock_mhz) {
                if util >= thresholds.busy_util_threshold_pct {
                    busy_clocks.push(clk);
                }
            }
            if let Some(w) = g.power_limit_watts {
                pwr_seen = true;
                if w < thresholds.min_power_limit_watts {
                    pwr_ok = false;
                }
            }
            if let Some(m) = g.fb_total_mib {
                fb_seen = true;
                if m < thresholds.min_fb_total_mib {
                    fb_ok = false;
                }
            }
        }
    }

    let coverage_pct = if expected_slots == 0 {
        0
    } else {
        (((observed_slots as u128) * 100) / (expected_slots as u128))
            .min(u64::MAX as u128) as u64
    };
    let heartbeat_status = if observed_slots == 0 {
        EvalStatus::Unobserved
    } else if coverage_pct >= thresholds.min_heartbeat_coverage_pct {
        EvalStatus::Matched
    } else {
        EvalStatus::PotentialDiscrepancy
    };

    let model_conflict = models.len() > 1 || intra_slot_model_conflict;
    let observed_model = models.iter().next().copied();
    let compat_status = evaluate_profile_compatibility(profile_id, observed_model, model_conflict);

    let gpu_count_status = if observed_slots == 0 {
        EvalStatus::Unobserved
    } else if gpu_count_ok {
        EvalStatus::Matched
    } else {
        EvalStatus::PotentialDiscrepancy
    };

    let no_mig_status = if !mig_seen {
        EvalStatus::Unobserved
    } else if mig_ok {
        EvalStatus::Matched
    } else {
        EvalStatus::PotentialDiscrepancy
    };

    let no_xid_status = if !xid_seen {
        EvalStatus::Unobserved
    } else if xid_ok {
        EvalStatus::Matched
    } else {
        EvalStatus::PotentialDiscrepancy
    };

    let no_dbe_status = if first_dbe.is_empty() {
        EvalStatus::Unobserved
    } else if dbe_decreased {
        EvalStatus::Indeterminate
    } else if first_dbe
        .iter()
        .all(|(gid, &start)| last_dbe.get(gid).copied().unwrap_or(start) <= start)
    {
        EvalStatus::Matched
    } else {
        EvalStatus::PotentialDiscrepancy
    };

    let sm_clock_status = if compat_status != EvalStatus::Matched {
        EvalStatus::Indeterminate
    } else if busy_clocks.is_empty() {
        EvalStatus::Unobserved
    } else {
        let mid = busy_clocks.len() / 2;
        let (_, &mut median, _) = busy_clocks.select_nth_unstable(mid);
        if median >= thresholds.min_busy_sm_clock_mhz {
            EvalStatus::Matched
        } else {
            EvalStatus::PotentialDiscrepancy
        }
    };

    let power_status = if !pwr_seen {
        EvalStatus::Unobserved
    } else if pwr_ok {
        EvalStatus::Matched
    } else {
        EvalStatus::PotentialDiscrepancy
    };

    let fb_status = if !fb_seen {
        EvalStatus::Unobserved
    } else if fb_ok {
        EvalStatus::Matched
    } else {
        EvalStatus::PotentialDiscrepancy
    };

    let results = vec![
        ExpectationResult {
            id: "gpu-count".into(),
            kind: ExpectationKind::GpuCountEq {
                count: thresholds.expected_gpus,
            },
            status: gpu_count_status,
            source_classes: vec![source_class],
        },
        ExpectationResult {
            id: "gpu-model".into(),
            kind: ExpectationKind::GpuModelEq,
            status: compat_status,
            source_classes: vec![source_class],
        },
        ExpectationResult {
            id: "no-mig".into(),
            kind: ExpectationKind::NoMig,
            status: no_mig_status,
            source_classes: vec![source_class],
        },
        ExpectationResult {
            id: "no-xid".into(),
            kind: ExpectationKind::NoXid,
            status: no_xid_status,
            source_classes: vec![source_class],
        },
        ExpectationResult {
            id: "no-dbe".into(),
            kind: ExpectationKind::NoEccDbeGrowth,
            status: no_dbe_status,
            source_classes: vec![SourceClass::Derived, source_class],
        },
        ExpectationResult {
            id: "sm-clock-busy".into(),
            kind: ExpectationKind::SmClockBusyMedian,
            status: sm_clock_status,
            source_classes: vec![SourceClass::Derived, source_class],
        },
        ExpectationResult {
            id: "power-limit".into(),
            kind: ExpectationKind::PowerLimit,
            status: power_status,
            source_classes: vec![source_class],
        },
        ExpectationResult {
            id: "fb-total".into(),
            kind: ExpectationKind::FbTotal,
            status: fb_status,
            source_classes: vec![source_class],
        },
        ExpectationResult {
            id: "heartbeat-coverage".into(),
            kind: ExpectationKind::HeartbeatCoverage,
            status: heartbeat_status,
            source_classes: vec![SourceClass::Derived],
        },
    ];

    let delivery_ids = [
        "gpu-count",
        "gpu-model",
        "no-mig",
        "no-xid",
        "no-dbe",
        "sm-clock-busy",
        "power-limit",
        "fb-total",
        "heartbeat-coverage",
    ];
    let unit = derive_settlement_unit(profile_id, 1, window_seconds, &delivery_ids, &results)?;
    Ok((results, unit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SUPPORTED_MODEL, SUPPORTED_PROFILE};

    fn synth_dcgm_slot(clock_mhz: u64, xid: u64, dbe: u64) -> String {
        let mut s = String::new();
        for g in 0..8 {
            s.push_str(&format!(
                "DCGM_FI_DEV_MIG_MODE{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 0\n\
                 DCGM_FI_DEV_XID_ERRORS{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} {xid}\n\
                 DCGM_FI_DEV_ECC_DBE_VOL_TOTAL{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} {dbe}\n\
                 DCGM_FI_DEV_SM_CLOCK{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} {clock_mhz}\n\
                 DCGM_FI_DEV_GPU_UTIL{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 92\n\
                 DCGM_FI_DEV_POWER_MGMT_LIMIT{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 700\n\
                 DCGM_FI_DEV_FB_TOTAL{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 81559\n"
            ));
        }
        s
    }

    #[test]
    fn dcgm_healthy_8xh100_window_matches_and_clock_cap_flags_discrepancy() {
        let healthy_slots: Vec<ScrapeSlot> = (0..4)
            .map(|i| parse_dcgm_prometheus_slot(i, &synth_dcgm_slot(1830, 0, 0)))
            .collect();
        let (_, unit_ok) = evaluate_dcgm_window(
            SUPPORTED_PROFILE,
            4,
            3600,
            &healthy_slots,
            &H100ProfileThresholds::default(),
            SourceClass::HardwareAttested,
        )
        .unwrap();
        assert_eq!(unit_ok.status, EvalStatus::Matched);
        assert_eq!(unit_ok.quantities.matched, 28_800);

        let capped_slots: Vec<ScrapeSlot> = (0..4)
            .map(|i| parse_dcgm_prometheus_slot(i, &synth_dcgm_slot(1100, 0, 0)))
            .collect();
        let (res_cap, unit_cap) = evaluate_dcgm_window(
            SUPPORTED_PROFILE,
            4,
            3600,
            &capped_slots,
            &H100ProfileThresholds::default(),
            SourceClass::HardwareAttested,
        )
        .unwrap();
        assert_eq!(unit_cap.status, EvalStatus::PotentialDiscrepancy);
        assert_eq!(unit_cap.quantities.potential_discrepancy, 28_800);
        assert_eq!(unit_cap.quantities.matched, 0);
        assert!(res_cap
            .iter()
            .any(|r| r.id == "sm-clock-busy" && r.status == EvalStatus::PotentialDiscrepancy));
    }

    fn parse_eval_status(s: &str) -> EvalStatus {
        match s {
            "matched" => EvalStatus::Matched,
            "potential_discrepancy" => EvalStatus::PotentialDiscrepancy,
            "indeterminate" => EvalStatus::Indeterminate,
            "unobserved" => EvalStatus::Unobserved,
            other => panic!("unexpected status {other}"),
        }
    }

    #[test]
    fn dcgm_cross_language_golden_vectors_match_c99_bit_exact() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testvectors/cem_dcgm_golden_v1.tsv");
        let text = std::fs::read_to_string(&path).expect("read cem_dcgm_golden_v1.tsv");

        let mut count = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = trimmed.split('\t').collect();
            assert_eq!(f.len(), 20, "expected 20 columns in {}", f[0]);
            let id = f[0];
            let exp_slots: usize = f[1].parse().unwrap();
            let obs_slots: usize = f[2].parse().unwrap();
            let win_secs: u64 = f[3].parse().unwrap();
            let gpu_count: usize = f[4].parse().unwrap();
            let model_mode: i32 = f[5].parse().unwrap();
            let mig0: u64 = f[6].parse().unwrap();
            let xid0: u64 = f[7].parse().unwrap();
            let dbe_start: u64 = f[8].parse().unwrap();
            let dbe_end: u64 = f[9].parse().unwrap();
            let sm_clk: u64 = f[10].parse().unwrap();
            let gpu_util: u64 = f[11].parse().unwrap();
            let pwr_w: u64 = f[12].parse().unwrap();
            let fb_mib: u64 = f[13].parse().unwrap();

            let mut slots = Vec::with_capacity(obs_slots);
            for s in 0..obs_slots {
                let dbe_val = if s + 1 == obs_slots { dbe_end } else { dbe_start };
                let mut prom = String::new();
                for g in 0..gpu_count {
                    let model_label = match model_mode {
                        0 => format!(",modelName=\"{SUPPORTED_MODEL}\""),
                        1 => ",modelName=\"NVIDIA A100-SXM4-80GB\"".to_string(),
                        2 => {
                            if g + 1 < gpu_count {
                                format!(",modelName=\"{SUPPORTED_MODEL}\"")
                            } else {
                                ",modelName=\"NVIDIA A100-SXM4-80GB\"".to_string()
                            }
                        }
                        3 => String::new(),
                        other => panic!("unexpected model_mode {other}"),
                    };
                    let mig = if g == 0 { mig0 } else { 0 };
                    let xid = if g == 0 { xid0 } else { 0 };
                    let dbe = if g == 3 { dbe_val } else { 0 };
                    prom.push_str(&format!(
                        "DCGM_FI_DEV_MIG_MODE{{gpu=\"{g}\"{model_label}}} {mig}\n\
                         DCGM_FI_DEV_XID_ERRORS{{gpu=\"{g}\"{model_label}}} {xid}\n\
                         DCGM_FI_DEV_ECC_DBE_VOL_TOTAL{{gpu=\"{g}\"{model_label}}} {dbe}\n\
                         DCGM_FI_DEV_SM_CLOCK{{gpu=\"{g}\"{model_label}}} {sm_clk}\n\
                         DCGM_FI_DEV_GPU_UTIL{{gpu=\"{g}\"{model_label}}} {gpu_util}\n\
                         DCGM_FI_DEV_POWER_MGMT_LIMIT{{gpu=\"{g}\"{model_label}}} {pwr_w}\n\
                         DCGM_FI_DEV_FB_TOTAL{{gpu=\"{g}\"{model_label}}} {fb_mib}\n"
                    ));
                }
                slots.push(parse_dcgm_prometheus_slot(s, &prom));
            }

            let (results, unit) = evaluate_dcgm_window(
                SUPPORTED_PROFILE,
                exp_slots,
                win_secs,
                &slots,
                &H100ProfileThresholds::default(),
                SourceClass::HardwareAttested,
            )
            .unwrap();

            let exp_rules: Vec<EvalStatus> = f[14].split(',').map(parse_eval_status).collect();
            assert_eq!(exp_rules.len(), 9);
            assert_eq!(results.len(), 9);
            for (idx, exp_st) in exp_rules.iter().enumerate() {
                assert_eq!(
                    results[idx].status, *exp_st,
                    "rule[{}] ({}) mismatch in {}",
                    idx, results[idx].id, id
                );
            }

            assert_eq!(unit.status, parse_eval_status(f[15]), "window status mismatch in {id}");
            assert_eq!(unit.quantities.matched, f[16].parse::<u64>().unwrap(), "matched mismatch in {id}");
            assert_eq!(
                unit.quantities.potential_discrepancy,
                f[17].parse::<u64>().unwrap(),
                "pd mismatch in {id}"
            );
            assert_eq!(
                unit.quantities.indeterminate,
                f[18].parse::<u64>().unwrap(),
                "ind mismatch in {id}"
            );
            assert_eq!(
                unit.quantities.unobserved,
                f[19].parse::<u64>().unwrap(),
                "unobs mismatch in {id}"
            );
            count += 1;
        }
        assert_eq!(count, 12);
    }

    #[test]
    fn parser_handles_tabs_timestamps_and_intra_slot_model_conflict_and_fb_kind() {
        let mut prom = String::new();
        for g in 0..8 {
            prom.push_str(&format!(
                "DCGM_FI_DEV_MIG_MODE{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}}\t0 1760000000000\n\
                 DCGM_FI_DEV_XID_ERRORS{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}}\t0\t1760000000000\n\
                 DCGM_FI_DEV_ECC_DBE_VOL_TOTAL{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 0 1760000000000\n\
                 DCGM_FI_DEV_SM_CLOCK{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}}\t1830 1760000000000\n\
                 DCGM_FI_DEV_GPU_UTIL{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 92 1760000000000\n\
                 DCGM_FI_DEV_POWER_MGMT_LIMIT{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 700 1760000000000\n\
                 DCGM_FI_DEV_FB_TOTAL{{gpu=\"{g}\",modelName=\"{SUPPORTED_MODEL}\"}} 81559 1760000000000\n"
            ));
        }
        let slots = vec![parse_dcgm_prometheus_slot(0, &prom)];
        let (res, unit) = evaluate_dcgm_window(
            SUPPORTED_PROFILE,
            1,
            3600,
            &slots,
            &H100ProfileThresholds::default(),
            SourceClass::HardwareAttested,
        )
        .unwrap();
        assert_eq!(unit.status, EvalStatus::Matched);
        let fb_rule = res.iter().find(|r| r.id == "fb-total").unwrap();
        assert_eq!(fb_rule.kind, ExpectationKind::FbTotal);

        // Conflicting modelName on the same GPU within a single slot must fail closed as Indeterminate
        let conflict_prom = prom.replacen(
            &format!("DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\"}}"),
            "DCGM_FI_DEV_SM_CLOCK{gpu=\"0\",modelName=\"NVIDIA A100-SXM4-80GB\"}",
            1,
        );
        let conflict_slots = vec![parse_dcgm_prometheus_slot(0, &conflict_prom)];
        let (cres, cunit) = evaluate_dcgm_window(
            SUPPORTED_PROFILE,
            1,
            3600,
            &conflict_slots,
            &H100ProfileThresholds::default(),
            SourceClass::HardwareAttested,
        )
        .unwrap();
        assert_eq!(cres[1].status, EvalStatus::Indeterminate);
        assert_eq!(cres[5].status, EvalStatus::Indeterminate);
        assert_eq!(cunit.status, EvalStatus::Indeterminate);
    }

    #[test]
    fn parser_rejects_escaped_label_spoof_duplicates_and_bad_floats() {
        // Escaped quote inside an earlier label must not spoof modelName or corrupt gpu parsing
        let spoof = format!(
            "DCGM_FI_DEV_SM_CLOCK{{note=\"x\\\",modelName=\\\"{SUPPORTED_MODEL}\\\"\",gpu=\"0\",modelName=\"NVIDIA A100\",}} 1830\n"
        );
        let slot = parse_dcgm_prometheus_slot(0, &spoof);
        let g0 = slot.gpus.get(&0).expect("valid escaped label line must parse");
        assert_eq!(g0.model_name.as_deref(), Some("NVIDIA A100"));
        assert_eq!(g0.sm_clock_mhz, Some(1830));

        // Invalid escapes, duplicate labels, negative/NaN/Inf/overflow values must be rejected
        let bad_lines = format!(
            "DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",note=\"bad\\xescape\"}} 1830\n\
             DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",gpu=\"1\",modelName=\"{SUPPORTED_MODEL}\"}} 1830\n\
             DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\",modelName=\"NVIDIA A100\"}} 1830\n\
             DCGM_FI_DEV_XID_ERRORS{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\"}} -1\n\
             DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\"}} -0.5\n\
             DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\"}} NaN\n\
             DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\"}} +Inf\n\
             DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\"}} 1e25\n\
             DCGM_FI_DEV_SM_CLOCK{{gpu=\"0\",modelName=\"{SUPPORTED_MODEL}\"}} 18446744073709551616.0\n"
        );
        let empty = parse_dcgm_prometheus_slot(0, &bad_lines);
        assert!(empty.gpus.is_empty());
    }

    #[test]
    fn dbe_counter_decrease_and_window_overflow_fail_closed() {
        let s0 = parse_dcgm_prometheus_slot(0, &synth_dcgm_slot(1830, 0, 5));
        let s1 = parse_dcgm_prometheus_slot(1, &synth_dcgm_slot(1830, 0, 2));
        let (res, unit) = evaluate_dcgm_window(
            SUPPORTED_PROFILE,
            2,
            3600,
            &[s0.clone(), s1.clone()],
            &H100ProfileThresholds::default(),
            SourceClass::HardwareAttested,
        )
        .unwrap();
        assert_eq!(res[4].status, EvalStatus::Indeterminate);
        assert_eq!(unit.status, EvalStatus::Indeterminate);

        assert_eq!(
            evaluate_dcgm_window(
                SUPPORTED_PROFILE,
                2,
                u64::MAX,
                &[s0, s1],
                &H100ProfileThresholds::default(),
                SourceClass::HardwareAttested,
            ),
            Err(CemError::ArithmeticOverflow)
        );
    }
}
