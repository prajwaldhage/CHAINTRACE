-- Run against workspace.db with sqlite3 -readonly.
PRAGMA query_only = ON;
SELECT name, sql FROM sqlite_master WHERE type='table';
SELECT id, created, json_extract(body,'$.source') AS source,
       COALESCE(json_extract(body,'$.scanStatus'),
         CASE WHEN json_extract(body,'$.source')='Inventory' THEN 'not_scanned'
              ELSE 'unrecorded' END) AS status,
       json_array_length(body,'$.report.rows') AS findings,
       json_extract(body,'$.report.gate') AS gate
FROM scans ORDER BY created DESC;

SELECT s.id, c.value ->> 'name' AS package, c.value ->> 'version' AS version,
       c.value ->> 'purl' AS ecosystem_and_coordinate
FROM scans s, json_each(s.body,'$.bom.components') c;

SELECT s.id, f.value ->> 'name' AS package, f.value ->> 'version' AS version,
       f.value ->> 'id' AS advisory, f.value -> 'aliases' AS aliases,
       f.value ->> 'source' AS source, f.value ->> 'cvss' AS cvss,
       f.value ->> 'severity' AS severity, f.value -> 'ranges' AS affected_ranges,
       f.value ->> 'upgrade' AS candidate_fix, f.value ->> 'status' AS risk,
       f.value -> 'path' AS evidence
FROM scans s, json_each(s.body,'$.report.rows') f;

SELECT s.id, f.value ->> 'name', f.value ->> 'version', f.value ->> 'id', count(*)
FROM scans s, json_each(s.body,'$.report.rows') f
GROUP BY 1,2,3,4 HAVING count(*) > 1;
