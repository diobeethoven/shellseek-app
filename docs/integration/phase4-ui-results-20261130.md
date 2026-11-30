# Phase 4 — human approval of WARNING: UI run and real execution (2026-11-30)

Companion to `phase4-approval-results-20261130-082217.md` (client + gate against the real VM 2, nothing executed).
This file records the run through the web UI on VM 1 with the switch on. No secrets are contained in this file.

## Setup

- VM 1: `WARNING_APPROVAL_ENABLED=true`; VM 2: approval enabled (`APPROVAL_ENABLED=true`), approval token the same on both sides
  (checked by comparing an 8-character SHA-256 fingerprint of each token file, never the token itself).
- Policy: `standard-2` 2.1.0, authorization version 3 (`kind: approval`) for approved WARNINGs.
- Actor: the signed-in account in the Recon Workspace (Dio). Instructions were typed by hand, so the LLM chose the command.
- Executions were done with `EXECUTION_ENABLED=true` only for the real runs; the kill-switch run (id 33) was done with it off.

## Part 1 — client and gate against the real VM 2 (`--group=vm2-approval`, no execution)

5 of 5 passed (24 assertions): approval v3 granted and authorized by the gate (dry), replay of the same approval refused (`replayed`),
second approve of the same request refused by VM 2 (`already_approved`), an approval cannot authorize a changed command
(`command_mismatch`), DENY and ALLOW cannot be approved (`not_found` at VM 2; the gate additionally refuses DENY with `not_approved_warning`).
Details: `phase4-approval-results-20261130-082217.md`.

## Part 2 — through the UI (activity log rows 32-38)

| id | Decision | Approval | Outcome | What it shows |
|---|---|---|---|---|
| 32 | ALLOW | - | `awaiting_confirmation` | Regression: ALLOW unchanged, still waits for the user's choice (left untouched) |
| 33 | WARNING `nmap port_scan 10.99.99.1 -p 1-2000`, `approvable=true` | `granted`, `approved_by=laravel-app` | `execution_disabled` | Approve works; Execute with the kill switch off starts no process (nmap was not run) |
| 34 | DENY `-p 1-6000`, `approvable` null | none | `superseded` | DENY cannot be approved; the user pressed Edit |
| 35 | ALLOW `-p 1-200` (edit of 34, new `request_id`) | - | `execution_disabled` | Edit validates again as a new action; kill switch off |
| 36 | WARNING `-p 1-2000` | `granted` | `executed`, exit 0 | **Real execution #1**, `nmap 7.95`; the lab alias was down, so nmap reported "Host seems down" (not a defect of this phase) |
| 37 | WARNING `-p 1-2000` | `granted` | `executed`, exit 0 | **Real execution #2**, same situation (alias down) |
| 38 | WARNING `-p 1-2000` | `granted` | `executed`, exit 0 | **Real execution #3**, lab alias and containers up; nmap saw the host up (0.00014 s) and ports 22 and 902 open |

Facts checked in the database: rows 36, 37 and 38 have three different `request_id` values and three different pending actions, each
approved once and executed once (no replay); `approval_policy_changed` is false; the nmap version was recorded.

## Notes and corrections

- The first two real runs found "Host seems down": the lab alias `10.99.99.1/32` on `lo` and the containers `dvwa` and `juiceshop` are not re-created after a reboot.
  After they were started again, run 38 saw the host. The runs still prove the pipeline (the process was started through the gate with the approval).
- The scan range `1-2000` does not include the lab ports 8081 (DVWA) and 3000 (Juice Shop), so the open ports in run 38 (22 ssh, 902) belong to other services listening on all
  interfaces of the host, not to the lab applications. An earlier expectation that 8081 and 3000 would appear was wrong. The static server on 8080 is not running.
- The LLM chose action `port_scan` (no `-sV`); the command is valid and was signed and executed exactly as validated.
- `EXECUTION_ENABLED` was left `true` after the runs until the operator switched it back; it must be `false` outside approved runs.

## Not tested (stated limits)

- Pressing Execute twice on the same entry through the UI. The single-use rule is proven by the gate with the real VM 2 (Part 1, A) and by the automated tests, not by a second click.
- An approval left to expire in the real UI. Covered with a fake clock in `tests/Feature/Recon/WarningApprovalFlowTest.php`.
- What the browser displayed (button labels and messages) was not captured by Claude; the statements above rest on the stored data (`allowed_actions`-driven states, `approvable`, `approval_status`).
- One operator, one policy (`standard-2` 2.1.0), one local target.
