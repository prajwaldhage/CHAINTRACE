# Six-package intelligence validation

The existing chaintrace-test upload is a static test fixture. The Docker app reanalyzed the source retained from revision 20 in revision 22, then refreshed intelligence from the Edge dashboard in revision 23. No demo loader or uploaded code execution was used. All three revisions have the same 21 finding keys. Reanalysis took 5.91 seconds end to end in one local measurement.

OSV returned 42 active records for six pins. The existing alias grouping reduced these to 21 findings. Each revision had 1 Reachable and 20 Unknown. The source analysis is partial. Of the 20 Unknown findings, 18 lack reviewed mappings and 2 lack a supported path. The observed static path is from the existing analyzer and does not prove external control or execution.

## Before and after

Revision 20 had no EPSS, KEV or priority value on any finding. The following values are from revision 22. CVE aliases, CVSS, operation, paths, reasons and verdicts were compared by package, version and advisory and remained unchanged. Revision 23 reproduced the probabilities, KEV flags, priorities and verdicts.

| Package | Version | OSV advisory | CVE | CVSS | EPSS probability | Percentile | Score date | EPSS | KEV | Priority | Verdict 20 to 22 |
|---|---|---|---|---:|---:|---:|---|---|---|---|---|
| flask | 2.2.5 | GHSA-68rp-wp8r-4726 | CVE-2026-27205 | 2.3 | 0.40500% | 36.63700% | 2026-12-19 | AVAILABLE | NOT_LISTED | LOW | unknown to unknown |
| idna | 3.7 | GHSA-65pc-fj4g-8rjx | CVE-2026-45409 | 5.3 | 0.44100% | 39.91800% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| jinja2 | 3.1.2 | GHSA-cpwx-vrp4-4pq7 | CVE-2025-27516 | 5.4 | 0.50800% | 44.85000% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| jinja2 | 3.1.2 | GHSA-gmj6-6f8f-6699 | CVE-2024-56201 | 8.8 | 0.30700% | 24.93200% | 2026-12-19 | AVAILABLE | NOT_LISTED | HIGH | unknown to unknown |
| jinja2 | 3.1.2 | GHSA-h5c8-rqwp-cp95 | CVE-2024-22195 | 5.4 | 0.89200% | 61.22200% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| jinja2 | 3.1.2 | GHSA-h75v-3vvj-5mfj | CVE-2024-34064 | 5.4 | 0.97900% | 63.94600% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| jinja2 | 3.1.2 | GHSA-q2x7-8rv6-6q7h | CVE-2024-56326 | 7.8 | 0.52200% | 45.78700% | 2026-12-19 | AVAILABLE | NOT_LISTED | HIGH | unknown to unknown |
| pyyaml | 5.3.1 | GHSA-8q59-q68h-6hv4 | CVE-2020-14343 | 9.8 | 6.24000% | 93.88000% | 2026-12-19 | AVAILABLE | NOT_LISTED | CRITICAL | reachable to reachable |
| requests | 2.31.0 | GHSA-9hjg-9r4m-mvj7 | CVE-2024-47081 | 5.3 | 1.04000% | 65.69300% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| requests | 2.31.0 | GHSA-9wx4-h78v-vm56 | CVE-2024-35195 | 5.6 | 0.34000% | 29.11000% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| requests | 2.31.0 | GHSA-gc5v-m9x4-r6x2 | CVE-2026-25645 | 4.4 | 0.30100% | 24.21100% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-2xpw-w6gg-jr37 | CVE-2025-66471 | 8.9 | 0.73100% | 56.04500% | 2026-12-19 | AVAILABLE | NOT_LISTED | HIGH | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-34jh-p97f-mpxf | CVE-2024-37891 | 4.4 | 1.14100% | 68.32700% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-38jv-5279-wg99 | CVE-2026-21441 | 7.5 | 3.13100% | 88.55500% | 2026-12-19 | AVAILABLE | NOT_LISTED | HIGH | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-8988-9cw3-xx77 | CVE-2026-97687 | 7.6 | 0.24500% | 16.33300% | 2026-12-19 | AVAILABLE | NOT_LISTED | HIGH | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-g4mx-q9vg-27p4 | CVE-2023-45803 | 4.2 | 0.59300% | 49.90600% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-gm62-xv2j-4w53 | CVE-2025-66418 | 8.9 | 0.73100% | 56.04500% | 2026-12-19 | AVAILABLE | NOT_LISTED | HIGH | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-pq67-6m6q-mj2v | CVE-2025-50181 | 5.3 | 0.49400% | 43.95600% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-qccp-gfcp-xxvc | CVE-2026-44431 | 5.3 | 0.40300% | 36.37800% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-v845-jxx5-vc9f | CVE-2023-43804 | 5.9 | 1.36000% | 73.24100% | 2026-12-19 | AVAILABLE | NOT_LISTED | MEDIUM | unknown to unknown |
| urllib3 | 1.26.5 | GHSA-vxq7-64xx-v4gw | CVE-2026-97689 | 8.9 | 0.44000% | 39.81800% | 2026-12-19 | AVAILABLE | NOT_LISTED | HIGH | unknown to unknown |

## Recorded evidence and limitations

The mapping column describes the bundled review status. Unavailable means no matching reviewed operation. Only actual static paths are included. The absence of a path is not a negative reachability proof.

| Advisory | Operation | Mapping | Static check | Recorded path | Reason | Priority factors |
|---|---|---|---|---|---|---|
| GHSA-68rp-wp8r-4726 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 2.3, EPSS 0.405% |
| GHSA-65pc-fj4g-8rjx | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 5.3, EPSS 0.441% |
| GHSA-cpwx-vrp4-4pq7 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 5.4, EPSS 0.508% |
| GHSA-gmj6-6f8f-6699 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 8.8, EPSS 0.307% |
| GHSA-h5c8-rqwp-cp95 | jinja2.filters.do_xmlattr | curated | inconclusive | None recorded | CALL_GRAPH_INCOMPLETE | CVSS 5.4, EPSS 0.892% |
| GHSA-h75v-3vvj-5mfj | jinja2.filters.do_xmlattr | curated | inconclusive | None recorded | CALL_GRAPH_INCOMPLETE | CVSS 5.4, EPSS 0.979% |
| GHSA-q2x7-8rv6-6q7h | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 7.8, EPSS 0.522% |
| GHSA-8q59-q68h-6hv4 | yaml.FullLoader | curated | static_path | app.parse_config (app.py:6) -> yaml.FullLoader (app.py:7) | STATIC_PATH_FOUND | Reachable, CVSS 9.8, EPSS 6.240% |
| GHSA-9hjg-9r4m-mvj7 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 5.3, EPSS 1.040% |
| GHSA-9wx4-h78v-vm56 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 5.6, EPSS 0.340% |
| GHSA-gc5v-m9x4-r6x2 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 4.4, EPSS 0.301% |
| GHSA-2xpw-w6gg-jr37 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 8.9, EPSS 0.731% |
| GHSA-34jh-p97f-mpxf | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 4.4, EPSS 1.141% |
| GHSA-38jv-5279-wg99 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 7.5, EPSS 3.131% |
| GHSA-8988-9cw3-xx77 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 7.6, EPSS 0.245% |
| GHSA-g4mx-q9vg-27p4 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 4.2, EPSS 0.593% |
| GHSA-gm62-xv2j-4w53 | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 8.9, EPSS 0.731% |
| GHSA-pq67-6m6q-mj2v | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 5.3, EPSS 0.494% |
| GHSA-qccp-gfcp-xxvc | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 5.3, EPSS 0.403% |
| GHSA-v845-jxx5-vc9f | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 5.9, EPSS 1.360% |
| GHSA-vxq7-64xx-v4gw | Unavailable | unavailable | not_checked | None recorded | VULNERABLE_SYMBOL_UNKNOWN | CVSS 8.9, EPSS 0.440% |

Sources include the stored OSV responses summarized in the scan, [FIRST EPSS](https://api.first.org/epss/) and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog 2026.12.18. Absence from that catalog cannot rule out exploitation. [GitHub Advisory Database](https://github.com/advisories/GHSA-9hjg-9r4m-mvj7) independently confirms the selected Requests alias and CVSS.
