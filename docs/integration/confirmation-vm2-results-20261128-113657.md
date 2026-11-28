# Confirmation flow against the real Scope Enforcer — nothing executed

- Generated: 2026-11-28T11:36:57+07:00 by `SHELLSEEK_VM2_CONFIRM=1 ./vendor/bin/pest --group=vm2-confirm` on VM 1
- Scope Enforcer: `http://192.168.140.20:8000`; real client, real gate, real HMAC verification (real secret, not printed).
- Kill switch forced off and ProcessRunner is a failing stub: no process was started. In-memory database. No secrets in this file.
- "match = no" means the backend answered differently from the expectation (a policy finding), not a Laravel failure.

| Scenario | Expected | Actual | Match | Note |
|---|---|---|---|---|
| C1 prepare ALLOW | ALLOW | ALLOW | yes | policy 2.0.2; reason_details not sent; checks not sent |
| C2 Execute (switch off) | execution_not_completed | execution_not_completed | yes | gate_refusal none, execution_status disabled; second Execute HTTP 409 |
| C3 edit -> 8.8.8.8 | DENY | DENY | yes | new id differs: yes; reasons: target: di luar scope yang diizinkan.; risk: tingkat risiko HIGH melanggar batas keamanan; ditolak. |
| C4 edit -p 8081 then Execute | ALLOW | ALLOW | yes | gate_refusal none, result execution_not_completed |
| C5 edit -p 1-2000 | WARNING | WARNING | yes | Execute HTTP 403; reasons: -p: jumlah port (2000) melebihi batas otomatis (1000); perlu persetujuan manusia.; risk: tingkat risiko MEDIUM memerlukan persetujuan manusia. |
| C6 edit --script vuln | DENY | DENY | yes | reasons: --script: nilai tidak diizinkan.; risk: tingkat risiko HIGH melanggar batas keamanan; ditolak. |
| C7 cancel then Execute | 409 | 409 | yes | cancel status cancelled; log outcome cancelled |
| C8 Execute after expiry | reauthorization_required | reauthorization_required | yes | new decision ALLOW; new id differs: yes |
| C9 wrong token | DENY (fail-closed: http_401) | DENY (fail-closed: http_401) | yes | Execute HTTP 403 |
| C10 DB-tampered target | gate_refused | gate_refused | yes | gate_refusal signature_invalid |
