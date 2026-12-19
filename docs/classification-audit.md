# Dormant and Exposed evidence audit

## Verified scope

Revisions 26 and 29 share snapshot f6f04d6d430f2f8f7b539c49d6060fda02a58690074ccd1520bccd9dde87f82b. Revision 29 came from the 4,110-byte synthetic chaintrace-advanced-demo.zip through Edge and Docker. No uploaded code was executed. All 99 package, version and advisory keys matched. No verdict changed. The run had 25 dependencies, 167 active OSV records, 7 parsed Python files, 0 skipped, 3 reviewed mappings, 309 persisted evidence records and no reviewer decisions. SQLite foreign_key_check was clean. 94 findings had EPSS scores and KEV checks. Five lacked CVE aliases. One KEV match did not determine application exposure.

## Why the counts are zero

backend/analysis.py:72-86 tracks coarse argument origins. ReachEngine uses public module boundaries at line 156. The only positive automatic assignment in risk_court at lines 213-245 is reachable. It cannot prove absence of paths, untrusted input, triggering conditions or effective sanitization. MAPPINGS at lines 17-21 contains three curated records. The unsupported With statement at services/images.py:5 inside services.images.inspect_image is recorded at backend/analysis.py:150. It stops local statement collection. The global count affects run completeness in backend/foundation.py:149-165, not the per-finding verdict. Its impact on individual operations remains unassessed.

backend/main.py:483 invokes risk_court. compile_review at line 150 counts results. apply_review at line 542 records manual assertions separately and withholds contradictory clearance decisions. backend/engine.py:40 handles report and policy. backend/database.py:37 counts final verdicts. frontend/app/page.tsx:788 renders totals. Evidence paths now exclude OSV-only notes. Reviewer assertions cannot alone produce a passing gate. No schema change was needed.

## Recorded primary Unknown reasons

Counts reflect stored primary codes. A zero does not imply the condition was checked or ruled out.

| Code | Findings |
|---|---:|
| VULNERABLE_SYMBOL_UNKNOWN | 96 |
| SYMBOL_MAPPING_UNVERIFIED | 0 |
| ADVISORY_NOT_ENRICHED | 0 |
| ENTRY_POINT_UNCONFIRMED | 0 |
| CALL_TARGET_UNRESOLVED | 0 |
| DEPENDENCY_INTERNALS_UNAVAILABLE | 0 |
| CONFIGURATION_UNKNOWN | 0 |
| CALL_GRAPH_INCOMPLETE | 0 |
| ANALYSIS_NOT_RUN | 0 |
| ANALYSIS_ERROR | 0 |
| INSUFFICIENT_EVIDENCE | 0 |

## Finding comparison

There is no independent scenario PDF. The available Team Alt F4 Squad slides show architecture and fictional UI examples. Expected verdicts are unspecified and the scenario tests are unscored for every row. The comparison checks persisted consistency only. No negative proof or automated taint chain exists for any row. Input origins refer to the existing bounded analyzer. Package-match summaries are excluded from the path column.

| Package | Version | Advisory | Rev 26 | Rev 29 | Operation | Recorded static path | Input origin | Limitation |
|---|---|---|---|---|---|---|---|---|
| bleach | 6.0.0 | GHSA-8rfp-98v4-mmr6 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| bleach | 6.0.0 | GHSA-gj48-438w-jh9v | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| certifi | 2023.7.22 | GHSA-248v-346w-9cwc | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| certifi | 2023.7.22 | GHSA-6q48-6c7w-9gw2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-3ww4-gg4f-jr7f | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-537c-gmf6-5ccf | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-6vqw-3v5j-54x4 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-9v9h-cgj8-h64p | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-h4gh-qq45-vh27 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-jfhm-5ghh-2f97 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-m959-cc7f-wv43 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-r6ph-v2qm-q3c2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | GHSA-v8gr-m533-ghj9 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | PYSEC-2026-3553 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| cryptography | 41.0.3 | PYSEC-2026-3554 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| flask | 2.2.5 | GHSA-68rp-wp8r-4726 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| idna | 3.7 | GHSA-65pc-fj4g-8rjx | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| jinja2 | 3.1.2 | GHSA-cpwx-vrp4-4pq7 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| jinja2 | 3.1.2 | GHSA-gmj6-6f8f-6699 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| jinja2 | 3.1.2 | GHSA-h5c8-rqwp-cp95 | reachable | reachable | jinja2.filters.do_xmlattr | app.report_entry (app.py:4) -> services.reports.render_attributes (services/reports.py:3) -> jinja2.filters.do_xmlattr (services/reports.py:4) | public function argument | INPUT_ORIGIN_UNKNOWN |
| jinja2 | 3.1.2 | GHSA-h75v-3vvj-5mfj | reachable | reachable | jinja2.filters.do_xmlattr | app.report_entry (app.py:4) -> services.reports.render_attributes (services/reports.py:3) -> jinja2.filters.do_xmlattr (services/reports.py:4) | public function argument | INPUT_ORIGIN_UNKNOWN |
| jinja2 | 3.1.2 | GHSA-q2x7-8rv6-6q7h | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-22hg-r758-rrw9 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-24rc-8hj2-v98c | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-254f-3936-288h | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-27h8-gf7j-v5hc | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-332p-7hrc-92wf | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-3f63-hfp8-52jq | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-3j72-p6qg-6xp7 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-44wm-f244-xhp3 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-4558-3h8r-v8xp | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-45hq-cxwh-f6vc | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-462x-pgg6-55fp | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-4rm8-3hmm-39fg | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-4x4j-2g7c-83w6 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-58r4-6rv3-gfh8 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-5x8w-8jj5-q52h | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-5x94-69rx-g8h2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-5xm2-6676-qcp9 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-62p4-gmf7-7g93 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-65qm-jvmh-6pqg | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-6r8x-57c9-28j4 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-74r2-7ff9-mjj2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-7mwm-ghpf-9vrm | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-8g5g-8vmr-9782 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-8v84-f9pq-wr9x | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-9hw9-ch79-4vh6 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-9v9v-9qvf-h2hj | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-c6hw-5grf-ff96 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-f2g6-542v-9j58 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-fc9g-5qg7-mf45 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-fj7v-r99m-22gq | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-g7cr-3p24-7wf7 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-g842-9rc4-69pw | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-gg2r-wvfm-q9rx | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-j4m9-6w36-pw47 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-j7hp-h8jx-5ppr | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-jg86-v3jv-hrpm | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-jjj6-mw9f-p565 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-mrfp-p49p-3hf2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-p4wg-p73j-c528 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-p8hx-v2p6-rp84 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-pchr-8j38-3x4p | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-phj9-mv4w-65pm | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-q45j-58j2-45rg | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-r73j-pqj5-w3x7 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-rfgq-q3w2-pmv2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-vjc4-5qp5-m44j | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-vx6w-vv9f-6gvg | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-w889-685w-c8fh | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-wjx4-4jcj-g98j | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-wqgw-9xfh-qf2g | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-xcvg-w56q-r89m | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-xgh8-jp6q-p5x8 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-xj96-63gp-2gmr | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | GHSA-xvh5-g6gv-559v | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pillow | 10.0.0 | PYSEC-2023-175 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| pyyaml | 5.3.1 | GHSA-8q59-q68h-6hv4 | reachable | reachable | yaml.FullLoader | app.shipping_entry (app.py:7) -> services.shipping.trusted_config (services/shipping.py:3) -> yaml.FullLoader (services/shipping.py:4) | literal input | TRIGGER_CONDITION_UNKNOWN |
| requests | 2.31.0 | GHSA-9hjg-9r4m-mvj7 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| requests | 2.31.0 | GHSA-9wx4-h78v-vm56 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| requests | 2.31.0 | GHSA-gc5v-m9x4-r6x2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-2xpw-w6gg-jr37 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-34jh-p97f-mpxf | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-38jv-5279-wg99 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-8988-9cw3-xx77 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-g4mx-q9vg-27p4 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-gm62-xv2j-4w53 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-pq67-6m6q-mj2v | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-qccp-gfcp-xxvc | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-v845-jxx5-vc9f | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| urllib3 | 1.26.5 | GHSA-vxq7-64xx-v4gw | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-29vq-49wr-vm6x | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-2g68-c3qc-8985 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-87hc-h4r5-73f7 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-f9vj-2wh5-fj8j | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-g6x2-hccm-hh4m | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-hgf8-39gv-g3f2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-hrfv-mqp8-q5rw | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
| werkzeug | 2.2.3 | GHSA-q34m-jh98-gwm2 | unknown | unknown | Unmapped | None | not_checked | VULNERABLE_SYMBOL_UNKNOWN |
