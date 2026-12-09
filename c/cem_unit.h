/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CEM_UNIT_H
#define CEM_UNIT_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    CEM_STATUS_MATCHED = 0,
    CEM_STATUS_POTENTIAL_DISCREPANCY = 1,
    CEM_STATUS_INDETERMINATE = 2,
    CEM_STATUS_UNOBSERVED = 3
} cem_status_t;

typedef struct {
    uint64_t matched;
    uint64_t potential_discrepancy;
    uint64_t indeterminate;
    uint64_t unobserved;
} cem_quantities_t;

typedef enum {
    CEM_SETTLE_PAY_MATCHED = 0,
    CEM_SETTLE_DISCREPANCY_REMEDY = 1,
    CEM_SETTLE_HOLD_OR_REJECT = 2
} cem_settlement_outcome_t;

static inline cem_status_t cem_aggregate_status(const cem_status_t *statuses, size_t n) {
    if (!statuses && n > 0U) return CEM_STATUS_INDETERMINATE;
    int has_indet = 0;
    int has_unobs = 0;
    for (size_t i = 0; i < n; ++i) {
        switch (statuses[i]) {
            case CEM_STATUS_POTENTIAL_DISCREPANCY:
                return CEM_STATUS_POTENTIAL_DISCREPANCY;
            case CEM_STATUS_INDETERMINATE:
                has_indet = 1;
                break;
            case CEM_STATUS_UNOBSERVED:
                has_unobs = 1;
                break;
            case CEM_STATUS_MATCHED:
                break;
            default:
                has_indet = 1;
                break;
        }
    }
    if (has_indet) return CEM_STATUS_INDETERMINATE;
    if (has_unobs) return CEM_STATUS_UNOBSERVED;
    return CEM_STATUS_MATCHED;
}

static inline cem_quantities_t cem_allocate_atomic(uint64_t nominal_gpu_seconds, cem_status_t st) {
    cem_quantities_t q = {0, 0, 0, 0};
    switch (st) {
        case CEM_STATUS_MATCHED:               q.matched = nominal_gpu_seconds; break;
        case CEM_STATUS_POTENTIAL_DISCREPANCY: q.potential_discrepancy = nominal_gpu_seconds; break;
        case CEM_STATUS_INDETERMINATE:         q.indeterminate = nominal_gpu_seconds; break;
        case CEM_STATUS_UNOBSERVED:            q.unobserved = nominal_gpu_seconds; break;
        default:                               q.indeterminate = nominal_gpu_seconds; break;
    }
    return q;
}

static inline cem_settlement_outcome_t cem_evaluate_settlement(
    cem_status_t st,
    int sources_accepted,
    uint64_t window_end_epoch,
    uint64_t challenge_window_secs,
    uint64_t now_epoch,
    int explicit_discrepancy_opt_in
) {
    if (!sources_accepted) return CEM_SETTLE_HOLD_OR_REJECT;
    if (now_epoch < window_end_epoch || now_epoch - window_end_epoch < challenge_window_secs) {
        return CEM_SETTLE_HOLD_OR_REJECT;
    }
    if (st == CEM_STATUS_MATCHED) return CEM_SETTLE_PAY_MATCHED;
    if (st == CEM_STATUS_POTENTIAL_DISCREPANCY && explicit_discrepancy_opt_in) {
        return CEM_SETTLE_DISCREPANCY_REMEDY;
    }
    return CEM_SETTLE_HOLD_OR_REJECT;
}

#endif
