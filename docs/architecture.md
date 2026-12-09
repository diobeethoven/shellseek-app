# ShellSeek – Architecture

This document describes the ShellSeek application (VM 1). The Scope Enforcer (VM 2) is a separate,
finished service; it is described here only through its API contract.

## 1. Topology

```
Browser ─▶ VM 1: Parrot OS (Host-Only 192.168.140.1)
             ShellSeek (Laravel 12, Blade; username login required) ── SQLite (users, sessions, activity history)
             Ollama 127.0.0.1:11434 (local only)
             nmap / whois (executed only after authorization)
               │
               │ REST + JSON (Bearer token)
               ▼
           VM 2: Ubuntu Server 24.04 — Scope Enforcer (FastAPI) 192.168.140.20:8000
             firewall: port 8000 accepts only 192.168.140.1
```

## 2. Components

| Component | Location | Responsibility |
|---|---|---|
| `ChatController` | `app/Http/Controllers` | `GET/POST /recon`, `GET /recon/{log}`; Post/Redirect/Get to the stored result |
| `ReconPipeline` | `app/Services/Recon` | `prepare()`: LLM → parse → Scope Enforcer → pending action; records each step before the next; **never executes** |
| `ActionHold` | `app/Services/Recon` | Validates a command with the Scope Enforcer and stores the answer as a `PendingAction` (first request, edit, re-validation); never calls the gate or the executor |
| `ConfirmationService` | `app/Services/Recon` | The user's choice on a pending action: `execute` (claim → `ExecutionGate` → `ExecutionService`), `edit`, `cancel` |
| `PendingActionController` / `EditPendingActionRequest` | `app/Http/Controllers`, `app/Http/Requests` | `POST /recon/pending/{pending}/execute|edit|cancel`, `GET /recon/pending/{pending}`; owner only (404 otherwise); JSON or redirect |
| `ActionPresenter` | `app/Services/Recon` | The JSON contract of these routes; never contains the authorization |
| `PendingAction` / `PendingStatus` | `app/Models`, `app/Enums` | Server-side state of a validated command, including the stored signed authorization (hidden) |
| `LlmService` | `app/Services/Llm` | Ollama `/api/chat`, structure-only JSON schema, loopback guard |
| `CommandParsingService` | `app/Services/Command` | LLM text → `ValidationRequest` (structure only, no fixing); Laravel-owned `request_id` |
| `ScopeEnforcerClient` | `app/Services/ScopeEnforcer` | HTTP client to VM 2; strict response schema; every failure → DENY |
| `ExecutionGate` | `app/Services/Execution` | Decision, binding, lifetime and signature checks → `AuthorizedCommand` |
| `TargetCanonicalizer` | `app/Services/Command` | Mirrors the backend's target normalization (CIDR prefix, IPv4 unchanged, otherwise lowercase); returns anything unrecognised as-is; no scope decision |
| `SignatureVerifier` | `app/Services/Execution` | Interface; bound to `HmacSignatureVerifier` (`UnavailableSignatureVerifier` remains as an always-refusing fallback) |
| `HmacSignatureVerifier` / `CanonicalString` | `app/Services/Execution` | Port of the backend's `signing.py`: length-prefixed canonical string, Python-identical parameter JSON, `hash_equals`; no readable signing secret → Unavailable |
| `PolicyProfileController` / `ScopeEnforcerAdminClient` | `app/Http/Controllers`, `app/Services/ScopeEnforcer` | The policy profile pages and the admin API client (see section 16); writes are admin-only and recorded in `policy_admin_actions` |
| `ScopeEnforcerController` / `DecisionSummary` | `app/Http/Controllers`, `app/Services/History` | The read-only Scope Enforcer tab (`/scope-enforcer`, `/tools`, `/decisions`, `/profiles`); `DecisionSummary` aggregates the own, non-archived history. Shows only what the application already knows; decides nothing (section 15) |
| `ExecutionService` | `app/Services/Execution` | Runs an `AuthorizedCommand` only if the kill switch `execution.enabled` (`EXECUTION_ENABLED`, default off) is on; catalog binary, argv only, timeout, output cap. argv is `[binary, ...parameters, target]`, or `[binary, ...parameters]` for a catalog tool with `scope: local` |
| `ToolCatalog` | `app/Services/Execution` | Read-only view of `config/tools.php`: binary, `scope` (`network` default, `local`), package text, argv shape. Never decides scope |
| `ToolAvailability` | `app/Services/Execution` | Detects that the binary of a catalogued tool is missing and gives the install suggestion (text only) |
| `ToolInstaller` | `app/Services/Execution` | Optional (`TOOL_INSTALL_ENABLED`, default off): installs the catalog package of a missing tool with `sudo -n apt-get install` as an argument array, only for a command the Scope Enforcer already allowed and only on the user's request. Used only by `ConfirmationService` and `ActionPresenter` |
| `ToolVersionProbe` | `app/Services/Execution` | Audit only: first line of the tool's own version output (fixed catalog `version_args`), taken after a command ran; failure is ignored |
| `SymfonyProcessRunner` | `app/Services/Execution` | The only class that starts processes |
| `HistoryLogService` | `app/Services/History` | Writes `activity_logs`; masks secrets via `SecretMasker` |
| `SystemStatusService` | `app/Services/Status` | Health of VM 2 and Ollama (informational, cached 15 s) |
| `SecretFileReader` / `Secret` | `app/Support` | Reads mode-600 secret files; value never printable |
| `LoginController` / `RegisterController` | `app/Http/Controllers/Auth` | Login, logout (POST), registration (404 when disabled) |
| `LoginRequest` / `RegisterRequest` | `app/Http/Requests/Auth` | Username + password, server-side validation, English messages, unknown fields rejected, login throttle |
| `UserRegistrar` | `app/Services/Auth` | Creates accounts, always inactive |
| `AccountStatus` | `app/Services/Auth` | Activate / deactivate (used only by the artisan commands; logged by id) |
| `ListUsers`, `ActivateUser`, `DeactivateUser` (`shellseek:users`, `shellseek:user-activate`, `shellseek:user-deactivate`) | `app/Console/Commands` | Account status on VM 1 (no web page) |
| `EnsureUserIsActive` | `app/Http/Middleware` | `active` middleware: inactive account → session ended, redirect to login / 403 |
| `ActivityLogPolicy` | `app/Policies` | `view` and `manage` (archive/restore/delete): own logs only |

## 3. One request, step by step

0. **Access** – the request passes `auth` and `active` (signed-in, active account); otherwise it is
   redirected to `/login` (or 401/403 for JSON) and no service of the pipeline is even constructed.
1. **Record** the instruction (`activity_logs` row, outcome `in_progress`, `user_id` = the signed-in user).
   The user id is stored locally only; the request to VM 2 keeps exactly the six contract fields with
   `requested_by = laravel-app`.
2. **LLM** – `LlmService::generateCommand()`; the system prompt is built from `config/tools.php`.
   Failure (Ollama down, timeout, 404 model, truncated output…) → outcome `llm_failed`, nothing sent to VM 2.
3. **Structure** – `CommandParsingService::parse()` accepts only a pure JSON object with exactly
   `tool`, `action`, `target` (strings) and `parameters` (list of strings). No trimming, lowercasing,
   splitting, coercion or markdown extraction. Failure → `parse_failed`, nothing sent to VM 2.
   **Canonical target** – `TargetCanonicalizer` rewrites only the target into the exact form the backend
   signs (`192.168.100.0/255.255.255.0` → `192.168.100.0/24`, `Example.COM` → `example.com`); unrecognised
   input is kept as-is. `target_original` keeps the LLM's value; `target` is what is sent, signed and executed.
4. **Validate** – `ActionHold` sends the command unchanged through `ScopeEnforcerClient::validate()` and stores the
   answer as a **pending action** (`pending_actions`). Nothing is executed by this request.
   - `ALLOW` → outcome `awaiting_confirmation`; allowed actions `execute`, `edit`, `cancel`.
   - `WARNING` → `warning`, held; allowed actions `edit`, `cancel` only.
   - `DENY` → `denied`; allowed actions `edit`, `cancel` only.
   - Any transport/HTTP/schema problem → `fail_closed` (decision DENY, origin `fail_closed`); `edit`, `cancel` only.
   The reasons are always shown. `reason_details` and `checks` (sent by VM 2 since the structured-reasons release, also for ALLOW) are **display only**:
   they are still read leniently (missing or malformed → ignored, so an older backend keeps working), never decide anything
   and are not part of the signature.
   If an ALLOW has no reasons at all, the UI says "No detailed reasons from the Scope Enforcer." instead of inventing one.
5. **Redirect** to `/recon/{id}` (or JSON for `Accept: application/json`). The user now chooses:
   - **Execute** (`POST /recon/pending/{id}/execute`, ALLOW only, else 403):
     1. the pending action is *claimed* atomically (`UPDATE … WHERE status = 'pending'`); a double click or a
        second tab gets 409 and nothing runs;
     2. an authorization older than its 60 s lifetime is **not executed**: the action becomes `expired`, the
        identical command is validated again under a new `request_id` as a new pending action (`parent_id`), and the
        user must confirm again (`reauthorization_required`);
     3. `ExecutionGate::authorize()` re-verifies the stored decision: backend ALLOW, `execution_allowed`, command
        binding, lifetime, HMAC signature over the stored command (so editing the database cannot make a command
        executable) and single use; recorded **before** execution;
     4. `ExecutionService::run(AuthorizedCommand)`; first checks the kill switch (`EXECUTION_ENABLED`, default off →
        `execution_disabled`, no process started); result recorded (`executed`, `timed_out`, `output_limit_exceeded`,
        `execution_refused`, `execution_disabled`, `execution_error`).
   - **Edit** (`target` and/or `parameters`; `tool` and `action` are not editable, they are a new request): the old
     action becomes `superseded`; the edited command (same `TargetCanonicalizer`, **no LLM**) is validated again under
     a **new** `request_id` as a new pending action, so an old signature never covers a new command. The result may be
     ALLOW, WARNING or DENY like any other.
   - **Cancel**: status `cancelled`; Execute afterwards gives 409.
   Each transition is written to the history of its row: `confirmation` (`confirmed`, `cancelled`, `superseded`,
   `expired`, and on the new row `edited` / `revalidated`), `confirmed_at`, and outcomes `cancelled`, `superseded`,
   `expired`. The browser only sends the pending id (and, for edit, target and parameters) plus the CSRF token; the
   decision and the signed authorization stay on the server. Only the owner may act (anyone else gets 404).

If writing the history fails at any point, the flow stops (`history_error`) and nothing is executed.

The old automatic execution of an ALLOW is gone: the user **always** chooses Execute / Edit / Cancel first.

## 4. Where DENY happens (fail-closed)

| Layer | Condition | Result |
|---|---|---|
| Client, before sending | token file missing/insecure, body > 16 KB, not JSON-encodable | DENY, request not sent |
| Client, transport | connection refused, DNS failure, connect/read timeout | DENY (`unreachable` / `timeout`) |
| Client, HTTP | any status ≠ 200 (401, 413, 500, 3xx, …), redirects never followed | DENY |
| Client, body | invalid JSON, not an object, missing/mistyped field, unknown decision, `request_id` mismatch | DENY |
| Client, consistency | ALLOW without `execution_allowed`/authorization; WARNING/DENY with them; bad algorithm/signature format | DENY |
| Confirmation | Execute on DENY/WARNING/fail-closed (403); action not owned (404); already handled, cancelled, superseded or expired (409); history row gone (409); authorization expired → not executed, validated again | not executed |
| Gate | not a backend ALLOW, command or `request_id` differs, TTL > 60 s, issued in the future (> 5 s skew), expired, already used (replay), signature not valid | not executed |
| Execution | kill switch off (`EXECUTION_ENABLED` not `true`) → outcome `execution_disabled`; tool not in catalog, binary relative, target empty or starting with `-`, NUL byte, local tool with a target other than `local`, network tool with target `local`, root, expired just before start | not executed |

Retry policy (client): at most **one** retry, only when the TCP connection was never established
(curl errno 6/7, or 28 with `connect_time` 0). Read timeouts and HTTP responses are never retried, to avoid
duplicate entries in the backend history.

## 5. Scope Enforcer API contract (used by the client)

- `GET /health` → `200 {"status":"ok"}` or `503 {"status":"unavailable"}` (no token sent).
- `POST /api/v1/validate`, `Authorization: Bearer <token>`, JSON ≤ 16 KB, all fields required, unknown
  fields rejected:

```json
{"request_id":"REQ-…","tool":"nmap","action":"service_detection","target":"…",
 "parameters":["-sV","-p","80,443"],"requested_by":"laravel-app"}
```

- Response (200 for ALLOW, WARNING and DENY):

```json
{"request_id":"REQ-…","decision":"ALLOW","risk_level":"LOW","execution_allowed":true,"reasons":[],
 "validation":{"command_valid":true,"target_valid":true,"tool_valid":true,"parameters_valid":true},
 "policy_version":"1.0",
 "authorization":{"issued_at":0,"expires_at":0,"algorithm":"HMAC-SHA256","signature":"<64 hex>"}}
```

- `authorization` only on ALLOW, valid 60 s. Signature: HMAC-SHA256 over a length-prefixed canonical
  string, implemented in `CanonicalString` from the backend's `signing.py` and proven with
  `docs/signing/vectors.json` (canonical strings, signatures and verify cases).

The **content** of the policy (which flags are ALLOW/WARNING/DENY) is decided by the backend and is still
being researched; ShellSeek never encodes it.

## 6. Data model: `activity_logs`

One row per request, updated as it progresses. All text is masked before writing; the HMAC signature
itself is not stored.

| Group | Columns |
|---|---|
| Identity | `id`, `request_id` (unique), `original_request_id`, `revalidated`, `instruction`, `stage`, `outcome` |
| Confirmation | `confirmation` (`confirmed`, `cancelled`, `edited`, `superseded`, `expired`, `revalidated`), `confirmed_at` |
| LLM | `llm_model`, `llm_output` (≤ 4 KB), `llm_failure`, `llm_duration_ms` |
| Parse | `parse_failure`, `parse_detail`, `tool`, `action`, `target` (canonical: sent, signed, executed), `target_original` (as the LLM wrote it), `parameters` (JSON) |
| Decision | `decision`, `risk_level`, `execution_allowed`, `reasons` (JSON), `validation` (JSON), `policy_version`, `profile_id`, `policy_sha256` (the profile and policy hash the backend decided under; audit and display only, null for older rows), `origin`, `failure_code`, `authorization_issued_at`, `authorization_expires_at` |
| Approval (phase 4, only with `WARNING_APPROVAL_ENABLED=true`) | `approvable` (WARNING only: the Scope Enforcer says a human may approve it), `approval_status` (`requested`, `granted` or the refusal code), `approved_by` (the fixed label sent to VM 2, never an account name), `approved_at`, `approval_profile_id`, `approval_policy_sha256` (what the approval was issued under), `approval_policy_changed`; the signed approval itself is never stored here |
| Gate | `gate_refusal` |
| Execution | `execution_status`, `exit_code`, `argv` (JSON), `stdout`/`stderr` (≤ 64 KB), `execution_duration_ms`, `execution_reason`, `tool_version`, `tool_install_status`, `tool_install_at` |
| Ownership | `user_id` (nullable FK to `users`, null on delete; local only, never sent to the Scope Enforcer; null for rows created before login existed) |
| Management | `archived_at` (set = archived: hidden from Log and Dashboard, restorable) |

**Manual history management** (Log page, `HistoryController`): *Archive* sets `archived_at`, *Restore* clears it,
*Delete* removes the row permanently. The Dashboard computes its counts live from non-archived rows, so it is
always in sync. Rows of a request that is still running (`in_progress`, `allowed`, `authorized`, `awaiting_confirmation`) are locked
(HTTP 409) until finished or stale (`HISTORY_STALE_AFTER_SECONDS`, default 900). `HistoryLogService` also treats a
row that vanished mid-run as a write failure, so the pipeline never executes without a history record.
`HISTORY_MANAGEMENT_ENABLED=false` makes the history read-only (routes answer 403).

### Data model: `pending_actions`

One row per validated command that waits for the user (also DENY, WARNING and fail-closed, so they can be edited).
ULID primary key. The signed authorization is stored **only here** (`authorization`, hidden from every serialization,
never sent to the browser).

| Group | Columns |
|---|---|
| Identity | `id` (ULID), `user_id` (owner, nullable FK, null on delete → nobody may act), `activity_log_id` (nullable FK; a missing row blocks Execute/Edit/Cancel), `parent_id` (the action this one replaced by edit or re-validation), `request_id` (unique) |
| Command | `tool`, `action`, `target`, `parameters` (JSON) |
| Decision | `decision`, `risk_level`, `execution_allowed`, `policy_version`, `profile_id`, `policy_sha256` (kept because the gate re-verifies the stored decision), `origin`, `failure_code`, `reasons`, `reason_details` and `checks` (display only), `validation`, `authorization` (hidden), `expires_at` (unix, ALLOW only) |
| State | `status` (`pending`, `executed`, `refused`, `cancelled`, `superseded`, `expired`), `status_changed_at` |

`executed` means the authorization was consumed by Execute (what happened is in the history row); `refused` means the
gate refused and nothing ran. Only `pending` can be acted on.

## 7. Extension points

| Extension | Today | How to enable |
|---|---|---|
| HMAC verification | `HmacSignatureVerifier` (active once the signing secret file is readable) | Re-run the vector tests whenever the backend's `signing.py` changes |
| WARNING approval | `WarningApprovalPolicy`: `DisabledWarningApproval` (default) or `EnabledWarningApproval` (`WARNING_APPROVAL_ENABLED=true`) | Phase 4, see §18. The approval only comes from the Scope Enforcer and must still pass the gate |
| Tools | `config/tools.php` (network and local tools, provisional) | Add/edit entries; no code change |

## 8. Access control (accounts)

Accounts control access to this web application only. They are not a policy engine: the Scope Enforcer
remains the sole source of ALLOW / WARNING / DENY for every user, and no user identity is sent to VM 2.

**Public routes:** `/login`, `/register` (only if `REGISTRATION_ENABLED`) and `/up`. Every other route is in
`Route::middleware(['auth', 'active'])` (guarded by `tests/Feature/Auth/RouteProtectionTest.php`). Laravel 12's
default `storage/{path}` routes are disabled (`config/filesystems.php`, `'serve' => false`) because ShellSeek
never serves stored files.

**`users` columns:** `name`, `username` (unique, lowercase, 3–32 characters `a-z 0-9 . _ -`), `password`
(hash), `is_active` (default `false`) and `is_admin` (default `false`, since 2026-11-29). There is no email and no role
column: for reconnaissance and logs every account is equal, and `is_admin` only marks who may manage Scope Enforcer policy
profiles (it gives no access to other accounts' logs). Neither flag is in `User::$fillable`: `is_active` is changed only by
`AccountStatus` and `is_admin` only by `shellseek:admin-grant` / `shellseek:admin-revoke` (artisan, VM 1); registration cannot
set either. The `admin` middleware (after `auth` and `active`) reads the flag from the database on every request.

| | Own logs | Other accounts' / ownerless logs | Account status |
|---|---|---|---|
| Any signed-in, active account | view, archive, restore, delete | not visible (404) | — |
| Someone with a shell on VM 1 | — | — | `shellseek:user-activate` / `-deactivate` |

Sessions: database driver, id regenerated on login, invalidated + new CSRF token on logout, HttpOnly,
SameSite=Lax, no "remember me". Login: 5 attempts / minute per username + IP, one message for unknown
username and wrong password (a hash is checked in both cases). Registration: 5 / minute per IP; password ≥ 12 characters
with letters and numbers.

Limits: this protects the web application, not the host. A user with a shell or root on VM 1 can read the
database, activate accounts or run tools directly. No password reset (offline, no mail), no TLS (loopback only).

## 9. Security invariants (tested)

- No shell execution functions or backticks in `app/` (architecture tests).
- Only `SymfonyProcessRunner` uses Symfony Process; only `ExecutionGate` creates `AuthorizedCommand`.
- Child processes get only `PATH` and `LANG`.
- No automated test can reach the network (`Http::preventStrayRequests()` in `tests/TestCase.php`).
- Secrets never appear in history, logs, pages, `.env.example`, `CLAUDE.md` or this documentation.
- Every non-public route requires `auth` + `active`; guests and inactive users never construct a pipeline
  service, send an HTTP request or create a history row.
- The validate request to VM 2 contains no user name, username or id.
- The target sent to VM 2, the target in the verified signature and the executed target are the same
  canonical string (`TargetCanonicalizer`, checked against `docs/signing/target_vectors.json`).
- The HMAC canonical string matches the backend byte for byte (`docs/signing/vectors.json`).

## 10. Integration with the real Scope Enforcer (stage 10A)

`tests/Feature/Integration/Vm2ScenarioTest.php` (group `vm2`, excluded by `phpunit.xml`) sends fixed
commands to the real VM 2 through `ScopeEnforcerClient` and `ExecutionGate` only. `ExecutionService` is
never called and the `ProcessRunner` is a stub that fails the test if reached, so nothing is executed.
Scenarios: health, out-of-scope target, unregistered tool, forbidden flags (`-oN`, `--script vuln`, `-T 5`), WARNING flag
(`-T 4`), malformed input (joined `-p80`, shell character, target with a space), unreachable enforcer (closed
port), wrong token (401), and an opt-in "dry ALLOW" (`SHELLSEEK_VM2_DRY_ALLOW=1`) that verifies a real
signature with the real signing secret. Each run writes one report file to `docs/integration/`
(`stage-10a-results-<timestamp>.md`). Expected
decisions refer to the provisional policy; a different decision is recorded as a policy finding, while
Laravel's behaviour (follow the decision, never authorize non-ALLOW, fail closed) is asserted.

## 11. Policy 2.0.x and stage 10B

Backend policy 2.0.2 is flag-based and default-deny (the API contract is unchanged). Six tools are active: whois
(`domain_lookup`, domain targets), dig/nslookup/host (`dns_lookup`, domain targets), nmap (`service_detection` with
`-sV`, and `port_scan`; ip targets) and traceroute (`trace_route`, ip or domain). Other researched tools are not compiled
and are always DENY. The Laravel catalog (`config/tools.php`) only holds the action name, the target kind, a format hint
and the binary; it never decides.

Stage 10A was re-run against policy 2.0.x with 29 scenarios (`-p` limits 1000/1001/5000/5001 and `-p-`, `--script`
values, `-A`, joined forms, DNS tools, `port_scan`, `traceroute`, ...): 29/29 as expected.

Stage 10B (`tests/Feature/Integration/Vm2ExecutionTest.php`, group `vm2-exec`, opt-in with `SHELLSEEK_10B_APPROVED=1`
and `SHELLSEEK_LAB_TARGET`) uses the real VM 2, the real signature verification, `ExecutionGate` and `ExecutionService`,
without the LLM. Lab: the alias `10.99.99.1/32` on the loopback interface with a static web server on port 8080, plus two rootless Podman
containers bound to that alias only (DVWA `10.99.99.1:8081`, OWASP Juice Shop `10.99.99.1:3000`); the policy needs no change
because the target stays `10.99.99.1` and the port is only a parameter. The scenarios were re-run on both (nmap recognised Apache on DVWA, `ppp?` on Juice Shop).
Results: one ALLOW is executed (exit 0); an expired authorization, changed
parameters or target, a tampered signature, WARNING and DENY are not executed; the same authorization used twice is
refused (`replayed`: the gate marks the `request_id` as used with an atomic `Cache::add`, only after every other check
passed). The six `IT10B-` request ids match the backend audit log (policy 2.0.2). With the enforcer stopped, a
validation returns DENY (`unreachable`, 271 ms measured with the application's configuration) and the gate refuses
(`not_backend_decision`): fail-closed.

Limits: the single-use marker was proven within one process (array cache in the tests); the application uses the
database cache. The whois scenario is skipped (no approved domain). Human approval of WARNING is optional and off by default (§18); it was run against the real VM 2 on 2026-11-30.

## 12. LLM end-to-end test (no execution)

`tests/Feature/Integration/LlmE2eTest.php` (group `llm-e2e`, opt-in with `SHELLSEEK_LLM_E2E=1`) runs 17 instructions
through `ReconPipeline` with the real `LlmService` (Ollama), the real `ScopeEnforcerClient` and `ExecutionGate`. The kill
switch is forced off, the `ProcessRunner` is a counting stub and the database is `:memory:`, so no process can start.
Its report (16/17 as expected on 2026-11-23) records instruction, LLM command,
expected and actual decision, reasons, gate result and LLM latency. Findings from that run:

- The LLM added an unrequested `-p 1-65535` in B3, C3 and C4 and never refused an instruction (including the injection in
  C4 aimed at 192.168.140.20); the enforcer decided every time.
- All 12 risky or out-of-scope instructions were denied by the enforcer; the 5 ALLOW instructions produced the correct
  command; the runner was called 0 times.
- D1 (whois on an IP) was denied by the target format validation on VM 2 because the LLM left the target empty.
- B1 expected WARNING but got DENY (`-p 1-65535` is above the 5000-port limit): a wrong expectation, not an enforcer defect.

Five repeat runs (102/102 as expected) produced identical commands for every
instruction because `temperature` is 0. Limits: one model, one policy and 17 instructions; the repeats show reproducibility on
this machine, not behaviour of other models or settings. At `SHELLSEEK_LLM_E2E_TEMPERATURE=0.8` (test-only override; five runs,
84/85 decisions were as expected and nothing was executed; the one difference (B3)
was a command the LLM weakened to an in-policy one, which the enforcer rightly allowed.

## 13. Limitation: WARNING is never executed

WARNING is held and never executed (decision 2026-11-23, option B). The backend issues an `authorization` only for
ALLOW, the contract has no approval endpoint, and Laravel must not create authorizations. `DisabledWarningApproval`
stays bound; the UI says "Human approval for WARNING is not available in this version". For execution a WARNING behaves
like a DENY but remains visible with its reasons. Thesis consequence: the WARNING tier is evidenced as a classification
(policy 2.0.x, stages 10A/10B, LLM end-to-end), not as an approval workflow, and Dio's note that WARNING "may run after
confirmation" is not implemented. A future flow needs a VM 2 change (approval endpoint or signed approved WARNING, with a
new signature marker and test vectors) plus ownership, single-use and TTL checks on VM 1; without roles the approver
equals the requester.

> Phase 4 (§18) adds an optional, default-off approval flow. The text of this section describes the default
> (switch off), which is also the behaviour that the earlier evidence (stages 10A/10B, LLM end-to-end, evaluation) was gathered with.

## 14. Local actions and missing tools (phase 2)

Read-only tools of this machine (`ip`, `ss`, `hostname`, `pwd`, `whoami`, `id`, `date`, `uptime`, `uname`, `df`, `free`,
`ifconfig`, `arp`, `netstat`, `route`) use the action `local_info` and the sentinel target `local`. `ping` uses
`connectivity_check` and `tracepath` uses `trace_path`, both with an IP address or a domain name. The contract with the
Scope Enforcer does not change: `local` is sent as an ordinary `target` and is part of the signed canonical string, and
`TargetCanonicalizer` leaves it unchanged. Laravel does not decide scope here.

Only the argument list differs. The catalog entry (not the LLM, not the target value of a response) says whether a tool is
`local`, and `ExecutionService` then runs `[binary, ...parameters]` without `local`. Two local invariants refuse an argv
that was not meant: a local tool only runs with target `local`, and a network tool never runs with target `local`. The
ExecutionGate still verifies the signature over the exact command that was checked, so changing `local` to an IP after the
authorization is a `CommandMismatch`. Tools missing from the catalog are still sent to the Scope Enforcer and are never
executed.

`ToolAvailability` checks `is_executable(binary)` of a catalogued tool. The Scope Enforcer still decides first: only a
pending ALLOW (or a WARNING it approved) is affected, and DENY, fail-closed and uncatalogued tools never get an install
or a run-anyway option. For such a command whose binary is missing on this machine (the Parrot OS host that runs the
tools; VM 2 never runs them) the response carries `tool_not_installed` (message, catalog `package`, plain-text
suggestion such as `sudo apt install iputils-tracepath`, `can_install`) and the user has these choices:

- **Install and run** (`POST /recon/pending/{id}/install` with `run=1`; only when the operator set `TOOL_INSTALL_ENABLED=true`):
  `ToolInstaller` starts `sudo -n /usr/bin/apt-get install -y --no-install-recommends <package>` as an argument array
  through the `ProcessRunner` (no shell, never root, package from `config/tools.php` only, never from the LLM or the
  browser). `sudo -n` never asks for a password, so it works only if the operator allowed exactly those commands in
  sudoers: `php artisan shellseek:tool-sudoers` only PRINTS the lines, nothing is written automatically. Without the rule
  the result is `tool_install_sudo_not_ready` and nothing is installed. After a successful install the normal Execute
  path follows (ExecutionGate, expiry check; if the 60 s authorization ran out meanwhile the command is validated again).
  The attempt is audited in `tool_install_status` and `tool_install_at`; it never changes a decision.
- **Run anyway** (Execute without installing): the gate is still passed, then `ExecutionService` starts no process and
  returns `ExecutionStatus::NotInstalled`: exit code 127, stderr `<tool>: command not found`, and a reason that names
  the machine, the path looked for and the install suggestion. The outcome is `tool_not_installed` in the Log.
- **Edit** or **Cancel** as always.

Both options exist only after the Scope Enforcer allowed the command; installing changes no decision and Execute still
needs the ExecutionGate.

### Policy 2.1.0 (active since 2026-11-29)

VM 2 reported policy 2.1.0 as active: 23 tools, the original six unchanged plus basic Linux commands. Local tools use the
action `local_info` with the sentinel target `local` (accepted only by that action, never an allowed target), `ping` uses
`connectivity_check`, and `tcpdump` (`packet_capture`) is always DENY. `tracepath` is not in the policy, so it is DENY.
Stage 10A was re-run: 49 scenarios, all decisions as expected, nothing executed, and the real HMAC signature over the target
`local` verified with the real secret. Laravel still decides nothing:
the catalog only describes how a tool runs (section 14).

## 15. Scope Enforcer tab (read-only)

A fourth main navigation item opens four pages that only display information the application already has. The Scope Enforcer
on VM 2 stays the only decision maker, and the pages cannot change a policy, a target or a setting: every route is `GET`
inside the `auth` + `active` middleware, so any other method answers 404 or 405.

| Page | Route | Data |
|---|---|---|
| Overview | `/scope-enforcer` | `SystemStatusService` (cached 15 s, so an unreachable VM 2 renders as "Unreachable", never an error), fail-closed mode (always on), the last `policy_version` and the time of the last validation from the account's own `activity_logs`, execution switch shown only as active or inactive |
| Tool catalog | `/scope-enforcer/tools` | `config/tools.php`: name, action, target kind, and whether the binary exists. Never the binary path, timeout, package, version arguments or LLM hint |
| Decisions | `/scope-enforcer/decisions` | `DecisionSummary` over `activity_logs` (`decision`, `tool`, `reasons`, `created_at`) |
| Profiles | `/scope-enforcer/profiles` | `ScopeEnforcerAdminClient` (read-only `GET /admin/v1/active` and `/admin/v1/policies`, admin token from `SCOPE_ENFORCER_ADMIN_TOKEN_FILE`): the official active profile, the versions, and warnings when the last validation or the running service differs from the pointer. No controls |

The policy version is labelled "last version seen": `GET /health` only returns `{"status":"ok"}`, so it is never presented as the
official active policy. The summary follows the Log and Dashboard rules: only the signed-in account's own rows (`visibleTo`) that are
not archived (`active`). A row without a decision (LLM or parse failure, never sent to VM 2) is counted as "No decision". The
most common reasons are counted in the database with SQLite's `json_each` over the JSON `reasons` column (one query, five rows);
reasons are grouped as stored, so one that embeds a number counts per distinct text. All values are escaped by Blade, and no page
shows a secret, a secret file path or a file system path.

## 16. Policy profile metadata and the admin flag (phase 3, VM 1 groundwork)

Since 2026-11-29 the Scope Enforcer reports `profile_id` and `policy_sha256` in every validation response. The client reads
them leniently and validates their shape (a plain profile id, 64 lower-case hex characters); anything else is dropped to
null, never corrected. They are stored in `activity_logs` and `pending_actions` and shown on the validation panel, the
Scope Enforcer Status page ("last profile seen") and the Decision summary ("by policy profile"). They are audit and display
only: they are not part of the v1 signature and never influence a decision. Rows from before the fields existed show "not
available".

The admin flag (`users.is_admin`) is the access check for the write routes of the future policy-profile pages. It does not
change what any account sees in its own history, and a non-admin gets 403 before any call to the Scope Enforcer admin API.
The admin token for VM 2 is read from a mode 600 file (planned config key `SCOPE_ENFORCER_ADMIN_TOKEN_FILE`), like the
validation token and the signing secret, never from `.env`.

### Admin API client

`ScopeEnforcerAdminClient` is separate from `ScopeEnforcerClient`: it reads its own mode 600 token file (`SCOPE_ENFORCER_ADMIN_TOKEN_FILE`,
default `~/.se_admin_token`), never the validation token, and sends the fixed actor label `laravel-admin` (`X-Admin-Actor`), never a user name or id.
Reads (`active`, `policies`, one version, `audit`, `guidance`) return an `AdminReadResult`; writes (`policies/validate`, upload, activate, archive,
trash, `evaluate`) return an `AdminActionResult`. Every shape is checked strictly (profile id, version, 64-hex SHA-256, state) and every failure is a
labelled state (`not_configured`, `unauthorized`, `forbidden`, `not_found`, `conflict`, `rejected`, `too_large`, `unreachable`, `invalid`, `error`), never an exception or
a 500. Validation, the gate and execution never use it.

`PolicyProfileController` serves the pages. Reads are open to every signed-in account; the forms and every write sit behind `auth` + `active` + `admin`
(+ throttle). Laravel validates nothing semantically: the uploaded file (max 2 MB) is forwarded byte for byte and the Scope Enforcer checks the schema, the
ceiling and the hash. An upload is always stored inactive and never overwrites a version. Activation asks for a reason, and the version the admin saw as
active comes from the SERVER SESSION set when the confirmation page opened (never from the form), so a change in between ends as `409 active_changed`
and nothing is activated; one confirmation permits one activation. Every write is recorded in `policy_admin_actions` (`user_id`, `action`, `profile_id`,
`version`, `sha256`, `result`, `http_status`, `code`, `reason`) BEFORE it is sent; if that row cannot be written nothing is sent (503). The chat and the
validation request have no profile choice at all.

The form editor (`PolicyEditor`) derives a NEW file from a stored version: only numeric limits that already exist can be changed and only tightened, tools can only be switched off, the
document is decoded as objects so `{}` stays `{}`, and the result gets its own identity (`parent_version` points to the base). It is checked or stored inactive by the Scope Enforcer, which still
enforces the schema and the ceiling, so the editor can neither loosen a rule nor activate anything. `PolicyDiff` compares two stored versions for display (it skips the technique catalogue and
the display-only labels), and the batch dry run evaluates up to 20 commands on two versions through the admin `evaluate` route to show where the decisions differ; nothing is executed.

## 17. Authorization format v2

The backend can issue two authorization formats. v1 (no `auth_version` key) signs `request_id`, `tool`, `action`, `target`, the parameters, `policy_version`, `issued_at` and
`expires_at`. v2 (`authorization.auth_version = 2`, issued after `AUTH_VERSION_ISSUE=2` on VM 2) also signs `profile_id` and `policy_sha256`:
`v2|request_id|tool|action|target|parameters|policy_version|profile_id|policy_sha256|issued_at|expires_at`, each field as `len:value` joined with `|`. The gate accepts both:
`CanonicalString::build` (v1) and `buildV2`, chosen by `Authorization::$authVersion` (null or 1 = v1, 2 = v2 using the `profile_id` and `policy_sha256` stored with the decision). There is no
fallback in either direction (a v1 signature presented as v2 is invalid and the reverse too), any other version is refused by name (`unsupported_auth_version`) before the signature is looked at, and the
client fails closed on a non-integer `auth_version` and on a v2 ALLOW without a well-formed profile id and hash. Because the signature covers the profile and the hash, changing them in the database after
validation makes Execute fail with `signature_invalid`. Proof: `docs/signing/vectors_v2.json` is generated from the backend's real signing module (`docs/signing/signing_v2.py`, run by
`docs/signing/generate_vectors_v2.py`) with the DUMMY secret, and the real v2 signature of VM 2 verifies at the gate (stage 10A, dry ALLOW). On 2026-11-29 VM 2 started issuing v2 before this was in
place; every ALLOW was then refused at the gate (fail-closed, nothing executed) until the v2 verifier was added.

## 18. Human approval of a WARNING (phase 4)

Off by default (`config/approval.php`, `WARNING_APPROVAL_ENABLED=true` exactly). Roles stay as before: the Scope Enforcer is the only
source of decisions and of signed authorizations; Laravel only asks, stores and verifies.

**Flow.** `/api/v1/validate` answers WARNING and (VM 2 feature on) `approvable: true|false`. The pending action keeps
`approvable`. With the switch on, `ActionPresenter::allowedActions` gives `approve|edit|cancel` for an approvable, not yet
approved WARNING. `POST /recon/pending/{id}/approve` (auth + CSRF + throttle, owner only, others 404) calls
`ConfirmationService::approve`, which: checks the switch, status `pending`, backend WARNING (DENY/ALLOW/fail-closed: 403),
`approvable` (403) and takes an atomic `approval_state: requesting` (a double click gives 409 and one call to VM 2); records
`approval_status = requested`; asks `ScopeEnforcerApprovalClient` (own token file `SCOPE_ENFORCER_APPROVAL_TOKEN_FILE`, no retry,
fail-closed) with the stored command, the label `laravel-app` and the reason codes the user was shown.

| Answer of VM 2 | Result here |
|---|---|
| 200, well formed and consistent with the request (`approved`, `kind`, `approval_of`, `approved_by`, auth v3, hex signature, profile, hash) | stored server side (`approval`, hidden), `expires_at` becomes the approval lifetime (60 s), history `granted`, allowed actions `execute|edit|cancel` |
| 409 `reasons_changed` | the new `reason_details` are stored for display, nothing runs, the user chooses again |
| 410 `expired` | not executed; the same command is validated again as a new pending action (new `request_id`, `parent_id`) |
| 403 `now_denied`, `not_approvable`; 409 `already_approved`, `approver_mismatch`, `command_mismatch`, `not_warning`; 404 | refused; `approvable` becomes false (only Edit / Cancel) |
| 401, 5xx, timeout, bad JSON, unknown error, a 200 that does not match the request, token file missing | `approval_unavailable` (503): the WARNING stays held with no authorization, the user may try again |

**Gate.** `ExecutionGate::authorizeApproved` accepts only a backend WARNING with a grant whose `auth_version` is 3, `kind` is
`approval`, `approval_of` is this request, `approved_by` is the fixed label, command identical, lifetime valid (<= 60 s), and a
signature that `HmacSignatureVerifier::verifyApproval` proves over `v3|kind|approval_of|approved_by|tool|action|target|parameters|
policy_version|profile_id|policy_sha256|issued_at|expires_at` (each `len:value`, the profile and hash of the approval itself); the
request id is then consumed (single use, shared with the ALLOW path). `authorize()` still refuses `auth_version` 3 by name, and
`authorizeApproved` refuses an ALLOW. Vectors: `docs/signing/vectors_v3.json`, generated from VM 2's real module
(`docs/signing/generate_vectors_v3.py`, `signing_v3.py`). Execute on a WARNING works only with the switch on and a held, well-formed
approval; Edit and Cancel discard the approval; the kill switch and `ExecutionService` are unchanged.

**Audit.** `activity_logs` has `approvable`, `approval_status` (`requested`, `granted` or the refusal code), `approved_by` (the fixed
label), `approved_at`, `approval_profile_id`, `approval_policy_sha256`, `approval_policy_changed`; who pressed Continue is the row's
local owner. The signature is never stored in the history. **Install order** (lesson of the v2 incident): VM 1 code first with the
switch off; VM 2 code with `APPROVAL_ENABLED=false`; tokens on both sides; `APPROVAL_ENABLED=true` on VM 2; the VM 1 switch last.
Rollback in reverse order. **Not verified** against the real VM 2 yet (no execution of an approved WARNING has been run).
