/* SPDX-License-Identifier: Apache-2.0 */
#include "cem_dcgm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static cem_status_t parse_status(const char *s) {
    if (strcmp(s, "matched") == 0) return CEM_STATUS_MATCHED;
    if (strcmp(s, "potential_discrepancy") == 0) return CEM_STATUS_POTENTIAL_DISCREPANCY;
    if (strcmp(s, "indeterminate") == 0) return CEM_STATUS_INDETERMINATE;
    if (strcmp(s, "unobserved") == 0) return CEM_STATUS_UNOBSERVED;
    fprintf(stderr, "FAIL: unknown status %s\n", s);
    exit(1);
}

static cem_scrape_slot_t make_slot(
    size_t gpu_count,
    int model_mode,
    int mig_gpu0,
    uint64_t xid_gpu0,
    uint64_t dbe_val,
    uint64_t sm_clk,
    uint64_t gpu_util,
    uint64_t pwr_w,
    uint64_t fb_mib
) {
    cem_scrape_slot_t sl;
    memset(&sl, 0, sizeof(sl));
    sl.gpu_count = gpu_count;
    for (size_t i = 0; i < gpu_count && i < CEM_MAX_GPUS_PER_SLOT; ++i) {
        cem_gpu_sample_t g;
        g.gpu_index = (uint32_t)i;
        if (model_mode == 3) {
            g.has_model = 0;
            g.model_matches_h100_sxm = 0;
        } else {
            g.has_model = 1;
            if (model_mode == 0) g.model_matches_h100_sxm = 1;
            else if (model_mode == 1) g.model_matches_h100_sxm = 0;
            else g.model_matches_h100_sxm = (i + 1 < gpu_count) ? 1 : 0;
        }
        g.has_mig = 1;
        g.mig_enabled = (i == 0) ? mig_gpu0 : 0;
        g.has_xid = 1;
        g.xid_errors = (i == 0) ? xid_gpu0 : 0;
        g.has_dbe = 1;
        g.ecc_dbe_total = (i == 3) ? dbe_val : 0;
        g.has_sm_clock = 1;
        g.sm_clock_mhz = sm_clk;
        g.has_gpu_util = 1;
        g.gpu_util_pct = gpu_util;
        g.has_power_limit = 1;
        g.power_limit_watts = pwr_w;
        g.has_fb_total = 1;
        g.fb_total_mib = fb_mib;
        sl.gpus[i] = g;
    }
    return sl;
}

static size_t verify_golden_tsv(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "FAIL: cannot open %s\n", path);
        exit(1);
    }
    cem_h100_thresholds_t th = cem_h100_default_thresholds();
    char line[2048];
    size_t count = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';

        char *f[20];
        size_t nf = 0;
        char *tok = line;
        while (nf < 20) {
            f[nf++] = tok;
            char *tab = strchr(tok, '\t');
            if (!tab) break;
            *tab = '\0';
            tok = tab + 1;
        }
        CHECK(nf == 20);

        size_t exp_slots = (size_t)strtoul(f[1], NULL, 10);
        size_t obs_slots = (size_t)strtoul(f[2], NULL, 10);
        uint64_t win_secs = (uint64_t)strtoull(f[3], NULL, 10);
        size_t gpu_count = (size_t)strtoul(f[4], NULL, 10);
        int model_mode = (int)strtol(f[5], NULL, 10);
        int mig0 = (int)strtol(f[6], NULL, 10);
        uint64_t xid0 = (uint64_t)strtoull(f[7], NULL, 10);
        uint64_t dbe_start = (uint64_t)strtoull(f[8], NULL, 10);
        uint64_t dbe_end = (uint64_t)strtoull(f[9], NULL, 10);
        uint64_t sm_clk = (uint64_t)strtoull(f[10], NULL, 10);
        uint64_t gpu_util = (uint64_t)strtoull(f[11], NULL, 10);
        uint64_t pwr_w = (uint64_t)strtoull(f[12], NULL, 10);
        uint64_t fb_mib = (uint64_t)strtoull(f[13], NULL, 10);

        cem_scrape_slot_t slots[16];
        CHECK(obs_slots <= 16);
        for (size_t s = 0; s < obs_slots; ++s) {
            uint64_t dbe_val = (s + 1 == obs_slots) ? dbe_end : dbe_start;
            slots[s] = make_slot(gpu_count, model_mode, mig0, xid0, dbe_val, sm_clk, gpu_util, pwr_w, fb_mib);
        }

        cem_dcgm_window_result_t res = cem_evaluate_dcgm_window(1, exp_slots, win_secs, slots, obs_slots, th);

        /* Verify all 9 canonical rule statuses bit-for-bit */
        char rules_buf[512];
        strncpy(rules_buf, f[14], sizeof(rules_buf) - 1);
        rules_buf[sizeof(rules_buf) - 1] = '\0';
        char *rp = rules_buf;
        for (size_t r = 0; r < CEM_DCGM_RULE_COUNT; ++r) {
            char *comma = strchr(rp, ',');
            if (comma) *comma = '\0';
            cem_status_t exp_r = parse_status(rp);
            if (res.rule_statuses[r] != exp_r) {
                fprintf(stderr, "FAIL %s rule[%zu]: got %d exp %d\n",
                        f[0], r, (int)res.rule_statuses[r], (int)exp_r);
                exit(1);
            }
            if (comma) rp = comma + 1;
        }

        cem_status_t exp_win = parse_status(f[15]);
        uint64_t exp_m = (uint64_t)strtoull(f[16], NULL, 10);
        uint64_t exp_pd = (uint64_t)strtoull(f[17], NULL, 10);
        uint64_t exp_ind = (uint64_t)strtoull(f[18], NULL, 10);
        uint64_t exp_unobs = (uint64_t)strtoull(f[19], NULL, 10);

        CHECK(res.window_status == exp_win);
        CHECK(res.quantities.matched == exp_m);
        CHECK(res.quantities.potential_discrepancy == exp_pd);
        CHECK(res.quantities.indeterminate == exp_ind);
        CHECK(res.quantities.unobserved == exp_unobs);
        count++;
    }
    fclose(fp);
    CHECK(count == 12);
    return count;
}

int main(void) {
    cem_h100_thresholds_t th = cem_h100_default_thresholds();

    /* Unsupported profile guard check */
    cem_scrape_slot_t clean[2] = {
        make_slot(8, 0, 0, 0, 0, 1830, 85, 700, 81559),
        make_slot(8, 0, 0, 0, 0, 1815, 85, 700, 81559)
    };
    cem_dcgm_window_result_t r_unsup = cem_evaluate_dcgm_window(0, 2, 3600, clean, 2, th);
    CHECK(r_unsup.rule_statuses[1] == CEM_STATUS_INDETERMINATE);
    CHECK(r_unsup.rule_statuses[5] == CEM_STATUS_INDETERMINATE);
    CHECK(r_unsup.window_status == CEM_STATUS_INDETERMINATE);
    CHECK(r_unsup.quantities.indeterminate == 28800U);

    /* Overflow and zero-bound guard checks */
    cem_dcgm_window_result_t r_ovf = cem_evaluate_dcgm_window(1, 2, UINT64_MAX, clean, 2, th);
    CHECK(r_ovf.window_status == CEM_STATUS_INDETERMINATE);
    CHECK(r_ovf.quantities.matched == 0U);
    CHECK(r_ovf.quantities.indeterminate == 0U);

    cem_dcgm_window_result_t r_zwin = cem_evaluate_dcgm_window(1, 2, 0U, clean, 2, th);
    CHECK(r_zwin.window_status == CEM_STATUS_INDETERMINATE);
    CHECK(r_zwin.quantities.matched == 0U);

    cem_h100_thresholds_t th_zero = th;
    th_zero.expected_gpus = 0U;
    cem_dcgm_window_result_t r_zgpu = cem_evaluate_dcgm_window(1, 2, 3600U, clean, 2, th_zero);
    CHECK(r_zgpu.window_status == CEM_STATUS_INDETERMINATE);
    CHECK(r_zgpu.quantities.matched == 0U);

    /* ECC DBE counter decrease fails closed as Indeterminate */
    cem_scrape_slot_t dbe_dec[2] = {
        make_slot(8, 0, 0, 0, 5, 1830, 85, 700, 81559),
        make_slot(8, 0, 0, 0, 2, 1815, 85, 700, 81559)
    };
    cem_dcgm_window_result_t r_dec = cem_evaluate_dcgm_window(1, 2, 3600U, dbe_dec, 2, th);
    CHECK(r_dec.rule_statuses[4] == CEM_STATUS_INDETERMINATE);
    CHECK(r_dec.window_status == CEM_STATUS_INDETERMINATE);

    /* Duplicate gpu_index in one slot fails closed as Indeterminate */
    cem_scrape_slot_t dup_idx = clean[0];
    dup_idx.gpus[1].gpu_index = 0U;
    cem_dcgm_window_result_t r_dup = cem_evaluate_dcgm_window(1, 1, 3600U, &dup_idx, 1, th);
    CHECK(r_dup.rule_statuses[0] == CEM_STATUS_INDETERMINATE);
    CHECK(r_dup.window_status == CEM_STATUS_INDETERMINATE);

    /* Overflow-safe coverage percentage check */
    CHECK(cem_coverage_pct_u64(UINT64_MAX / 2U, UINT64_MAX) == 49U);
    CHECK(cem_coverage_pct_u64(UINT64_MAX, UINT64_MAX) == 100U);

    /* GPU slot cap guard check: gpu_count > CEM_MAX_GPUS_PER_SLOT -> fail closed */
    cem_scrape_slot_t over_gpus = make_slot(8, 0, 0, 0, 0, 1830, 85, 700, 81559);
    over_gpus.gpu_count = CEM_MAX_GPUS_PER_SLOT + 1U;
    cem_dcgm_window_result_t r_gcap = cem_evaluate_dcgm_window(1, 1, 3600, &over_gpus, 1, th);
    CHECK(r_gcap.rule_statuses[0] == CEM_STATUS_INDETERMINATE);
    CHECK(r_gcap.window_status == CEM_STATUS_INDETERMINATE);
    CHECK(r_gcap.quantities.matched == 0U);

    /* Busy sample cap guard check: > CEM_MAX_BUSY_SAMPLES -> fail closed */
    size_t many_n = (CEM_MAX_BUSY_SAMPLES / 8U) + 1U;
    cem_scrape_slot_t *many = (cem_scrape_slot_t *)malloc(many_n * sizeof(cem_scrape_slot_t));
    CHECK(many != NULL);
    for (size_t i = 0; i < many_n; ++i) {
        many[i] = clean[0];
    }
    cem_dcgm_window_result_t r_bcap = cem_evaluate_dcgm_window(1, many_n, 3600, many, many_n, th);
    free(many);
    CHECK(r_bcap.rule_statuses[5] == CEM_STATUS_INDETERMINATE);
    CHECK(r_bcap.window_status == CEM_STATUS_INDETERMINATE);
    CHECK(r_bcap.quantities.matched == 0U);

    size_t n = verify_golden_tsv("testvectors/cem_dcgm_golden_v1.tsv");
    printf("cem_dcgm C99 9-rule tests PASS (unsupported + overflow + caps + %zu/%zu golden vectors)\n", n, n);
    return 0;
}
