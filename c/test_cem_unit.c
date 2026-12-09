/* SPDX-License-Identifier: Apache-2.0 */
#include "cem_unit.h"
#include <stdio.h>

int main(void) {
    const uint64_t nominal = 8ULL * 1ULL * 3600ULL;

    cem_status_t s_ok[3] = {CEM_STATUS_MATCHED, CEM_STATUS_MATCHED, CEM_STATUS_MATCHED};
    cem_status_t s_unobs[3] = {CEM_STATUS_MATCHED, CEM_STATUS_UNOBSERVED, CEM_STATUS_MATCHED};
    cem_status_t s_disc[3] = {CEM_STATUS_UNOBSERVED, CEM_STATUS_INDETERMINATE, CEM_STATUS_POTENTIAL_DISCREPANCY};
    cem_status_t s_bad[2] = {CEM_STATUS_MATCHED, (cem_status_t)99};

    if (cem_aggregate_status(s_ok, 3) != CEM_STATUS_MATCHED) return 1;
    if (cem_aggregate_status(s_unobs, 3) != CEM_STATUS_UNOBSERVED) return 2;
    if (cem_aggregate_status(s_disc, 3) != CEM_STATUS_POTENTIAL_DISCREPANCY) return 3;
    if (cem_aggregate_status(s_bad, 2) != CEM_STATUS_INDETERMINATE) return 11;
    if (cem_aggregate_status(NULL, 1) != CEM_STATUS_INDETERMINATE) return 12;

    cem_quantities_t q_ok = cem_allocate_atomic(nominal, CEM_STATUS_MATCHED);
    if (q_ok.matched != 28800ULL || q_ok.unobserved != 0ULL) return 4;

    cem_quantities_t q_unobs = cem_allocate_atomic(nominal, CEM_STATUS_UNOBSERVED);
    if (q_unobs.unobserved != 28800ULL || q_unobs.matched != 0ULL) return 5;

    cem_quantities_t q_bad = cem_allocate_atomic(nominal, (cem_status_t)99);
    if (q_bad.indeterminate != 28800ULL || q_bad.matched != 0ULL) return 13;

    /* Settlement safety rules */
    if (cem_evaluate_settlement(CEM_STATUS_UNOBSERVED, 1, 1000, 600, 2000, 1) != CEM_SETTLE_HOLD_OR_REJECT) return 6;
    if (cem_evaluate_settlement(CEM_STATUS_MATCHED, 0, 1000, 600, 2000, 1) != CEM_SETTLE_HOLD_OR_REJECT) return 7;
    if (cem_evaluate_settlement(CEM_STATUS_MATCHED, 1, 1000, 600, 1599, 1) != CEM_SETTLE_HOLD_OR_REJECT) return 8;
    if (cem_evaluate_settlement(CEM_STATUS_MATCHED, 1, 1000, 600, 1600, 0) != CEM_SETTLE_PAY_MATCHED) return 9;
    if (cem_evaluate_settlement(CEM_STATUS_POTENTIAL_DISCREPANCY, 1, 1000, 600, 1600, 0) != CEM_SETTLE_HOLD_OR_REJECT) return 10;
    if (cem_evaluate_settlement(CEM_STATUS_POTENTIAL_DISCREPANCY, 1, 1000, 600, 1600, 1) != CEM_SETTLE_DISCREPANCY_REMEDY) return 14;
    if (cem_evaluate_settlement(CEM_STATUS_MATCHED, 1, UINT64_MAX - 10ULL, 20ULL, UINT64_MAX, 0) != CEM_SETTLE_HOLD_OR_REJECT) return 15;

    printf("cem_unit C99: PASS (28800 GPU-Seconds atomic allocation + settlement rules verified)\n");
    return 0;
}
