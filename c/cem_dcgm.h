/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CEM_DCGM_H
#define CEM_DCGM_H

#include "cem_unit.h"
#include <stddef.h>
#include <stdint.h>

#define CEM_MAX_GPUS_PER_SLOT 16U
#define CEM_MAX_BUSY_SAMPLES  4096U
#define CEM_DCGM_RULE_COUNT   9U

typedef struct {
    uint32_t gpu_index;
    int      model_matches_h100_sxm;
    int      has_model;
    int      has_mig;
    int      mig_enabled;
    int      has_xid;
    uint64_t xid_errors;
    int      has_dbe;
    uint64_t ecc_dbe_total;
    int      has_sm_clock;
    uint64_t sm_clock_mhz;
    int      has_gpu_util;
    uint64_t gpu_util_pct;
    int      has_power_limit;
    uint64_t power_limit_watts;
    int      has_fb_total;
    uint64_t fb_total_mib;
} cem_gpu_sample_t;

typedef struct {
    size_t           gpu_count;
    cem_gpu_sample_t gpus[CEM_MAX_GPUS_PER_SLOT];
} cem_scrape_slot_t;

typedef struct {
    uint64_t expected_gpus;
    uint64_t min_busy_sm_clock_mhz;
    uint64_t busy_util_threshold_pct;
    uint64_t min_power_limit_watts;
    uint64_t min_fb_total_mib;
    uint64_t min_heartbeat_coverage_pct;
} cem_h100_thresholds_t;

static inline cem_h100_thresholds_t cem_h100_default_thresholds(void) {
    cem_h100_thresholds_t t;
    t.expected_gpus = 8U;
    t.min_busy_sm_clock_mhz = 1500U;
    t.busy_util_threshold_pct = 50U;
    t.min_power_limit_watts = 650U;
    t.min_fb_total_mib = 79000U;
    t.min_heartbeat_coverage_pct = 95U;
    return t;
}

typedef struct {
    cem_status_t     rule_statuses[CEM_DCGM_RULE_COUNT];
    cem_status_t     window_status;
    cem_quantities_t quantities;
} cem_dcgm_window_result_t;

static inline void cem_sift_down_u64(uint64_t *a, size_t start, size_t end) {
    size_t root = start;
    while (2U * root + 1U < end) {
        size_t child = 2U * root + 1U;
        if (child + 1U < end && a[child] < a[child + 1U]) {
            ++child;
        }
        if (a[root] >= a[child]) break;
        uint64_t tmp = a[root];
        a[root] = a[child];
        a[child] = tmp;
        root = child;
    }
}

static inline void cem_sort_u64(uint64_t *a, size_t n) {
    if (n < 2U) return;
    for (size_t i = n / 2U; i > 0U; --i) {
        cem_sift_down_u64(a, i - 1U, n);
    }
    for (size_t end = n - 1U; end > 0U; --end) {
        uint64_t tmp = a[end];
        a[end] = a[0];
        a[0] = tmp;
        cem_sift_down_u64(a, 0U, end);
    }
}

/* Exact floor((obs * 100) / exp) without uint64_t overflow; saturates at UINT64_MAX. */
static inline uint64_t cem_coverage_pct_u64(uint64_t obs, uint64_t exp) {
    if (exp == 0U) return 0U;
    if (obs <= UINT64_MAX / 100U) {
        return (obs * 100U) / exp;
    }
    uint64_t q = obs / exp;
    uint64_t r = obs % exp;
    uint64_t frac_q = 0U;
    uint64_t rem = 0U;
    for (unsigned int k = 0U; k < 100U; ++k) {
        if (r >= exp - rem) {
            rem -= (exp - r);
            frac_q++;
        } else {
            rem += r;
        }
    }
    if (q > (UINT64_MAX - frac_q) / 100U) {
        return UINT64_MAX;
    }
    return q * 100U + frac_q;
}

static inline cem_dcgm_window_result_t cem_evaluate_dcgm_window(
    int profile_supported,
    size_t expected_slots,
    uint64_t window_seconds,
    const cem_scrape_slot_t *slots,
    size_t slot_count,
    cem_h100_thresholds_t th
) {
    cem_dcgm_window_result_t out;
    size_t observed_slots = 0;

    int any_model = 0, any_non_matching_model = 0, any_matching_model = 0;
    int gpu_count_ok = 1;
    int gpu_cap_exceeded = 0;
    int busy_cap_exceeded = 0;
    int mig_seen = 0, mig_ok = 1;
    int xid_seen = 0, xid_ok = 1;
    int pwr_seen = 0, pwr_ok = 1;
    int fb_seen = 0, fb_ok = 1;

    int      dbe_seen[CEM_MAX_GPUS_PER_SLOT] = {0};
    uint64_t dbe_first[CEM_MAX_GPUS_PER_SLOT] = {0};
    uint64_t dbe_last[CEM_MAX_GPUS_PER_SLOT] = {0};
    int      dbe_decreased = 0;

    uint64_t busy_clocks[CEM_MAX_BUSY_SAMPLES];
    size_t   busy_count = 0;

    if (!slots) slot_count = 0;

    for (size_t s = 0; s < slot_count; ++s) {
        const cem_scrape_slot_t *sl = &slots[s];
        if (sl->gpu_count == 0) continue;
        observed_slots++;
        if (sl->gpu_count > CEM_MAX_GPUS_PER_SLOT) {
            gpu_cap_exceeded = 1;
        }
        if ((uint64_t)sl->gpu_count != th.expected_gpus) {
            gpu_count_ok = 0;
        }
        uint32_t seen_gpu_mask = 0U;
        size_t limit = sl->gpu_count < CEM_MAX_GPUS_PER_SLOT ? sl->gpu_count : CEM_MAX_GPUS_PER_SLOT;
        for (size_t i = 0; i < limit; ++i) {
            const cem_gpu_sample_t *g = &sl->gpus[i];
            if (g->gpu_index >= CEM_MAX_GPUS_PER_SLOT) {
                gpu_cap_exceeded = 1;
            } else {
                uint32_t bit = 1U << g->gpu_index;
                if (seen_gpu_mask & bit) {
                    gpu_cap_exceeded = 1;
                }
                seen_gpu_mask |= bit;
            }
            if (g->has_model) {
                any_model = 1;
                if (g->model_matches_h100_sxm) any_matching_model = 1;
                else any_non_matching_model = 1;
            }
            if (g->has_mig) {
                mig_seen = 1;
                if (g->mig_enabled) mig_ok = 0;
            }
            if (g->has_xid) {
                xid_seen = 1;
                if (g->xid_errors != 0) xid_ok = 0;
            }
            if (g->has_dbe) {
                if (g->gpu_index >= CEM_MAX_GPUS_PER_SLOT) {
                    gpu_cap_exceeded = 1;
                } else {
                    if (!dbe_seen[g->gpu_index]) {
                        dbe_seen[g->gpu_index] = 1;
                        dbe_first[g->gpu_index] = g->ecc_dbe_total;
                    } else if (g->ecc_dbe_total < dbe_last[g->gpu_index]) {
                        dbe_decreased = 1;
                    }
                    dbe_last[g->gpu_index] = g->ecc_dbe_total;
                }
            }
            if (g->has_gpu_util && g->has_sm_clock &&
                g->gpu_util_pct >= th.busy_util_threshold_pct) {
                if (busy_count < CEM_MAX_BUSY_SAMPLES) {
                    busy_clocks[busy_count++] = g->sm_clock_mhz;
                } else {
                    busy_cap_exceeded = 1;
                }
            }
            if (g->has_power_limit) {
                pwr_seen = 1;
                if (g->power_limit_watts < th.min_power_limit_watts) pwr_ok = 0;
            }
            if (g->has_fb_total) {
                fb_seen = 1;
                if (g->fb_total_mib < th.min_fb_total_mib) fb_ok = 0;
            }
        }
    }

    if (gpu_cap_exceeded) {
        out.rule_statuses[0] = CEM_STATUS_INDETERMINATE;
    } else {
        out.rule_statuses[0] = (observed_slots == 0)
            ? CEM_STATUS_UNOBSERVED
            : (gpu_count_ok ? CEM_STATUS_MATCHED : CEM_STATUS_POTENTIAL_DISCREPANCY);
    }

    cem_status_t compat;
    if (!profile_supported) {
        compat = CEM_STATUS_INDETERMINATE;
    } else if (!any_model) {
        compat = CEM_STATUS_UNOBSERVED;
    } else if (any_matching_model && any_non_matching_model) {
        compat = CEM_STATUS_INDETERMINATE;
    } else if (any_non_matching_model) {
        compat = CEM_STATUS_POTENTIAL_DISCREPANCY;
    } else {
        compat = CEM_STATUS_MATCHED;
    }
    out.rule_statuses[1] = compat;

    out.rule_statuses[2] = !mig_seen ? CEM_STATUS_UNOBSERVED
        : (mig_ok ? CEM_STATUS_MATCHED : CEM_STATUS_POTENTIAL_DISCREPANCY);

    out.rule_statuses[3] = !xid_seen ? CEM_STATUS_UNOBSERVED
        : (xid_ok ? CEM_STATUS_MATCHED : CEM_STATUS_POTENTIAL_DISCREPANCY);

    int any_dbe = 0, dbe_ok = 1;
    for (size_t g = 0; g < CEM_MAX_GPUS_PER_SLOT; ++g) {
        if (dbe_seen[g]) {
            any_dbe = 1;
            if (dbe_last[g] > dbe_first[g]) dbe_ok = 0;
        }
    }
    out.rule_statuses[4] = (gpu_cap_exceeded || dbe_decreased) ? CEM_STATUS_INDETERMINATE
        : (!any_dbe ? CEM_STATUS_UNOBSERVED
            : (dbe_ok ? CEM_STATUS_MATCHED : CEM_STATUS_POTENTIAL_DISCREPANCY));

    if (compat != CEM_STATUS_MATCHED || busy_cap_exceeded) {
        out.rule_statuses[5] = CEM_STATUS_INDETERMINATE;
    } else if (busy_count == 0) {
        out.rule_statuses[5] = CEM_STATUS_UNOBSERVED;
    } else {
        cem_sort_u64(busy_clocks, busy_count);
        uint64_t median = busy_clocks[busy_count / 2U];
        out.rule_statuses[5] = (median >= th.min_busy_sm_clock_mhz)
            ? CEM_STATUS_MATCHED
            : CEM_STATUS_POTENTIAL_DISCREPANCY;
    }

    out.rule_statuses[6] = !pwr_seen ? CEM_STATUS_UNOBSERVED
        : (pwr_ok ? CEM_STATUS_MATCHED : CEM_STATUS_POTENTIAL_DISCREPANCY);

    out.rule_statuses[7] = !fb_seen ? CEM_STATUS_UNOBSERVED
        : (fb_ok ? CEM_STATUS_MATCHED : CEM_STATUS_POTENTIAL_DISCREPANCY);

    uint64_t cov_pct = cem_coverage_pct_u64((uint64_t)observed_slots, (uint64_t)expected_slots);
    out.rule_statuses[8] = (observed_slots == 0) ? CEM_STATUS_UNOBSERVED
        : ((cov_pct >= th.min_heartbeat_coverage_pct) ? CEM_STATUS_MATCHED : CEM_STATUS_POTENTIAL_DISCREPANCY);

    /* Fail closed on zero window/GPU count or uint64_t nominal GPU-Seconds overflow */
    if (window_seconds == 0U || th.expected_gpus == 0U || window_seconds > UINT64_MAX / th.expected_gpus) {
        out.window_status = CEM_STATUS_INDETERMINATE;
        out.quantities = cem_allocate_atomic(0U, CEM_STATUS_INDETERMINATE);
        return out;
    }
    if (gpu_cap_exceeded || busy_cap_exceeded) {
        out.window_status = CEM_STATUS_INDETERMINATE;
        out.quantities = cem_allocate_atomic(th.expected_gpus * window_seconds, CEM_STATUS_INDETERMINATE);
        return out;
    }

    out.window_status = cem_aggregate_status(out.rule_statuses, CEM_DCGM_RULE_COUNT);
    out.quantities = cem_allocate_atomic(th.expected_gpus * window_seconds, out.window_status);
    return out;
}

#endif
