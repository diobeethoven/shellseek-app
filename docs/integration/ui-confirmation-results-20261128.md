# User-confirmation flow through the web UI (2026-11-28)

Manual run of the Execute / Edit / Cancel flow in **Recon Workspace** with the local LLM (Ollama) and the real Scope
Enforcer (policy 2.0.2), against the lab alias `10.99.99.1` (DVWA on port 8081). Reconnaissance only. `EXECUTION_ENABLED`
was `true` during the run (approved by the operator for this test). Data below is read from `activity_logs` (rows 22-32)
and `pending_actions`; times are Asia/Jakarta. Runbook: scenarios U1-U9.

## Results

| Scenario | Row | Time | Decision | Outcome | Observation |
|---|---|---|---|---|---|
| U1 + U2 | 22 | 20:54:38 | ALLOW | executed, exit 0 | `nmap -p 8081 -sV 10.99.99.1` ran once, only after Execute. |
| U4 (start) | 23 | 20:56:53 | ALLOW | superseded by an edit | Not executed. |
| U4 (edit to `8.8.8.8`) | 24 | 20:57:25 | DENY | denied | Reason: target outside the allowed scope; only Edit / Cancel offered. |
| U8 (start) | 25 | 20:59:56 | DENY | superseded by an edit | LLM wrote `-p 0-65535`; denied as an invalid port list and HIGH risk. |
| U9 (edit to `-p 8081`) | 26 | 21:00:45 | ALLOW | executed, exit 0 | New request id, ran once. |
| fresh run (see U3) | 27 | 21:06:45 | ALLOW | executed, exit 0 | Third real execution. |
| U5 (start) | 28 | 21:07:59 | ALLOW | superseded by an edit | Not executed. |
| U5 (edit to `-p 1-2000`) | 29 | 21:08:24 | WARNING | warning, held | Reason: port count above the automatic limit (1000), human approval needed. No Execute button. |
| U6 | 30 | 21:08:57 | ALLOW | cancelled | Not executed. |
| U7 (waited > 60 s) | 31 | 21:09:25 | ALLOW | authorization expired | Not executed; validated again as a new pending action (row 32, 21:10:43, left awaiting confirmation). |

## Checks

- `pgrep -a nmap` after the run: empty (no process left).
- Real executions in `activity_logs` (`outcome = executed`): **3** (rows 22, 26, 27). The runbook expected 2; the third is
  the extra Execute at 21:06:45, reported by the operator as a fresh U1/U2 used as the basis for U3.
- `pending_actions` status counts: executed 4, superseded 3, pending 3, cancelled 1, expired 1. The fourth `executed` row
  (created 13:37 UTC, before the UI run, no linked log row) was not produced by this run; it is probably a leftover of
  the opt-in confirmation integration test, but this was not verified.
- DENY and WARNING were never executed; the only executed rows are ALLOW rows the operator confirmed.

## Not verified from data

- **U3** (second Execute on an already handled action): a refused repeat creates no log row, so it cannot be seen in the
  database. The operator reports the scenario was done and that nothing ran twice; the on-screen message
  ("already handled") was not captured here. The gate also refuses replays (`GateRefusal::Replayed`, covered by tests).
- Step 5 of the runbook (VM 2 audit log) and the signature-not-in-page-source check were not part of this record.

## Observations

- All decisions and buttons match the confirmation design: ALLOW gets Execute / Edit / Cancel, WARNING and DENY only
  Edit / Cancel, every Edit gets a new request id and the old action becomes superseded.
- U8: the LLM chose `-p 0-65535` instead of `-p 1-65535`, so the DENY came from the invalid port list plus HIGH risk,
  not from the 5000-port limit. The outcome (DENY) is the same.
- Backend reasons are in Indonesian while the UI is English (known backend behaviour, a request to the backend owner).
- One run per scenario; the LLM is not deterministic.
