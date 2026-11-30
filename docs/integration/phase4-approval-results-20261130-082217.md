# Phase 4 results — real approval flow against VM 2, no execution

- Generated: 2026-11-30T08:22:17+07:00 by `SHELLSEEK_VM2_APPROVAL=1 ./vendor/bin/pest --group=vm2-approval` on VM 1
- Scope Enforcer: `http://192.168.140.20:8000`
- Nothing was executed: ExecutionService was never called and the ProcessRunner was a failing stub.
- No secrets are contained in this file.

| Scenario | request_id | Command | Validate | Approve | Gate | Note |
|---|---|---|---|---|---|---|
| A approve + gate | IT4APP-01M8N0QASD47Q7D55QJ7985E0D | nmap service_detection 192.0.2.1 ["-sV","-p","1-2000"] | WARNING (approvable=true) | granted | authorized (NOT executed) | v3 kind=approval, profile standard-2, policy_changed=false |
| A replay of the same approval | IT4APP-01M8N0QASD47Q7D55QJ7985E0D | nmap service_detection 192.0.2.1 ["-sV","-p","1-2000"] | WARNING | n/a | refused: replayed | single use |
| B first approve | IT4APP-01M8N0QAVJCD4DA563T5V5T26Q | nmap service_detection 192.0.2.1 ["-sV","-p","1-2500"] | WARNING | granted | n/a |  |
| B second approve (same request) | IT4APP-01M8N0QAVJCD4DA563T5V5T26Q | nmap service_detection 192.0.2.1 ["-sV","-p","1-2500"] | WARNING | refused: already_approved | n/a | expected: refused (already approved) |
| C changed port range, old approval | IT4APP-01M8N0QAW3Y6F29MWM6JSCZ81H | nmap service_detection 192.0.2.1 ["-sV","-p","1-3500"] | WARNING | granted | refused: command_mismatch | must be refused |
| D DENY cannot be approved | IT4APP-01M8N0QAWKYHR1K36R8C6TZNXD | nmap service_detection 192.0.2.1 ["-sV","-p","1-6000"] | DENY | refused: not_found | refused: not_approved_warning |  |
| E ALLOW is not a WARNING | IT4APP-01M8N0QAWZX5AKNE0Y5S1ZDVQM | nmap service_detection 192.0.2.1 ["-sV","-p","80"] | ALLOW | refused: not_found | n/a |  |
