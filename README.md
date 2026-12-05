# ShellSeek

ShellSeek is a web application for **LLM-assisted web reconnaissance (footprinting and scanning)** with an
independent **Scope Enforcer** in front of every command.

It is the application part (VM 1) of the thesis project
*"Implementation of a Scope Enforcer in LLM-Based Web Penetration Testing Using a Local LLM"*.

A user types an instruction in natural language. A **local LLM** (Ollama, `deepseek-coder:6.7b`) turns it
into a structured command. That command is **never trusted**: it is sent to the **Scope Enforcer**
(a separate FastAPI service on VM 2), which alone decides **ALLOW**, **WARNING** or **DENY**. Only a
signed, unexpired ALLOW for exactly that command may be executed.

Scope: footprinting and scanning on an isolated lab with authorized targets. **No exploitation features.**

> **Current status (2026-11-22)**
> - The Scope Enforcer's policy (which tools, actions and flags are ALLOW / WARNING / DENY) is still being
>   researched. ShellSeek does not depend on its content.
> - **Execution is disabled** by default: the kill switch `EXECUTION_ENABLED` is off unless it is exactly
>   `true` in `.env`. While off, requests are still validated and signatures verified, but nothing runs
>   (outcome `execution_disabled`). It is also disabled when the signing secret file is missing or insecure.
>   With the switch on and the secret readable, a signed ALLOW from VM 2 **is executed**. The HMAC verifier is ported from the backend's `signing.py` (authorization formats v1 and, since 2026-11-29, v2 that also binds the profile and the policy hash; v2 is proven with vectors generated from the backend's own module, and any other `auth_version` is refused by name), proven with its
>   test vectors (`docs/signing/`) and verified against a real VM 2 signature (stage 10A, "dry ALLOW").
> - **Real execution against a lab target was proven in stage 10B** (23 Nov 2026): one `nmap -sV -p 8080 10.99.99.1`
>   run against an isolated loopback lab alias; everything else was refused at the gate. Backend policy 2.0.2
>   was active then; since 2026-11-29 policy 2.1.0 is active (flag-based, default-deny; the six recon tools plus basic Linux
>   commands such as ping, ip and ss, with the sentinel target `local` for local tools). It allows the lab address `10.99.99.1` and the
>   documentation address `192.0.2.1` (TEST-NET-1, RFC 5737, never a real host); since 2026-12-05 also the lab VMs
>   `192.168.140.1`, `192.168.140.20`, `192.168.140.30` and `172.16.236.128` (earlier test reports predate this). Each authorization passes the gate only
>   once (`replayed`).
> - **Nothing runs without the user's confirmation** (since 2026-11-28): a validated command is stored as a pending
>   action and the user always chooses **Execute / Edit / Cancel** (ALLOW), or **Edit / Cancel** (WARNING, DENY, fail-closed).
>   Execute still goes through the ExecutionGate and the kill switch; an authorization older than 60 s is never executed but
>   validated again and must be confirmed again. See [docs/frontend-contract.md](docs/frontend-contract.md).
> - **WARNING is always held** and, by default, never executed. Since phase 4 an optional human-approval flow exists, switched
>   off by default (`WARNING_APPROVAL_ENABLED`): even then a WARNING is held until a human chose Continue and the Scope
>   Enforcer itself approved it. See "Limitation: WARNING is never executed" below.
> - Stage 10A (real VM 2, no execution) passed under policy 1.0, 1.0.1 and 2.0.x (29/29 scenarios as expected under
>   2.0.x, [stage-10a-v2-results.md](docs/integration/stage-10a-v2-results.md); 49 passed under 2.1.0 with the local-target
>   signature verified, [stage-10a-results-20261129-173126.md](docs/integration/stage-10a-results-20261129-173126.md)). Stage 10B (real execution, replay,
>   fail-closed): `docs/integration/stage-10b-results-*.md`.

---

## Roles

| Component | May | May not |
|---|---|---|
| LLM (Ollama, local) | Propose one structured command | Set or change scope rules, grant permission |
| ShellSeek (this app, Laravel) | Orchestrate the flow, show the UI, record history, run **authorized** commands | Make scope decisions, override the Scope Enforcer |
| Scope Enforcer (VM 2) | Decide ALLOW / WARNING / DENY, issue signed authorizations | Run tools or the LLM |
| Signed-in user (all accounts equal for recon and logs; an *admin* only manages policy profiles) | Run reconnaissance, see and manage **their own** logs | See other accounts' logs (admins neither), bypass the Scope Enforcer — every command of every user is still validated |

## How a request flows

```
instruction ─▶ LLM (127.0.0.1:11434) ─▶ structure check ─▶ canonical target ─▶ Scope Enforcer (VM 2)
                                                             │
              ┌──────────────────────────┬───────────────────┼─────────────────────┐
              ▼                          ▼                   ▼                     ▼
            ALLOW                     WARNING              DENY        unreachable / timeout / 401 /
              │                     held, shown        reasons shown   413 / 500 / bad JSON / bad schema
              ▼                                                          => treated as DENY
     pending action stored on the server (decision, reasons, signed authorization) -- nothing has run yet
              │
              ▼   the user chooses
     Execute (ALLOW only) / Edit (target, parameters -> validated again, new request_id) / Cancel
              │   Execute: authorization older than 60 s? -> not executed, validated again, confirm again
              ▼
     ExecutionGate: signature, expiry (≤ 60 s), exact command match, single use
              ▼
     ExecutionService: argv array, no shell, timeout, 1 MB output cap
```

Every step is written to the activity history **before** the next step starts. If the history cannot be
written, the flow stops and nothing is executed. See [docs/architecture.md](docs/architecture.md).

## Requirements

- PHP 8.2+ (developed on 8.4) with `pdo_sqlite`, `mbstring`, `curl`, `openssl`, `posix`
- Composer 2
- [Ollama](https://ollama.com) listening on `127.0.0.1:11434` with the model `deepseek-coder:6.7b`
- `nmap` and `whois` at `/usr/bin` (only used once execution is enabled)
- Network access to the Scope Enforcer (default `http://192.168.140.20:8000`)
- Node/npm are **not** required (plain CSS/JS in `public/`)

## Installation

```bash
cd ~/shellseek-app
composer install
cp .env.example .env          # then adjust if needed
php artisan key:generate
touch database/database.sqlite
php artisan migrate
```

### Secrets

Secrets are **never** stored in `.env`, the database, logs or the UI. Only their **file paths** are
configured, and the files are read at runtime:

| Variable | Default | Content |
|---|---|---|
| `SCOPE_ENFORCER_TOKEN_FILE` | `/home/dio/.se_token` | Bearer token for `POST /api/v1/validate` |
| `SCOPE_ENFORCER_SIGNING_SECRET_FILE` | `/home/dio/.se_signing_secret` | HMAC secret used to verify authorizations |

Both files must belong to the user running the app and have mode `600` (`chmod 600 <file>`); files with
group/other permissions are rejected (fail-closed). The Dashboard configuration section shows only presence and mode.

### Other configuration

| File | Purpose |
|---|---|
| `config/scope_enforcer.php` | Base URL, timeouts (`SCOPE_ENFORCER_*` in `.env`), fixed `requested_by`, 60 s TTL, 16 KB limit |
| `config/llm.php` | Ollama URL (must be loopback), model, timeouts, temperature 0 |
| `config/tools.php` | **Provisional tool catalog**: action, scope (`network` or `local`), target kind and LLM hint per tool, plus the absolute binary, timeout, an apt package name (suggestion text only) and optional version arguments. Local tools (`ip`, `ss`, `hostname`, ...) use the sentinel target `local` and run without a target. A missing binary disables Execute and shows an install suggestion; the application never installs anything. Edit it when the research is final — no code change needed. It is not a policy. |
| `config/execution.php` / `EXECUTION_ENABLED` | **Kill switch** (default off; only `true` — or Laravel's alias `(true)` — turns it on; anything else keeps it off), global max timeout (300 s), output cap, child environment (`PATH`, `LANG` only) |
| `APP_TIMEZONE` | Display timezone (default `UTC`; `.env.example` suggests `Asia/Jakarta`) |
| `HISTORY_MANAGEMENT_ENABLED` | Archive/Delete buttons on the Log page (default `true`; `false` = read-only history) |
| `HISTORY_STALE_AFTER_SECONDS` | A running request is locked against archive/delete until finished or this old (default `900`) |
| `config/auth_app.php` / `REGISTRATION_ENABLED` | Self-registration on/off (default `true`; `false` = `/register` answers 404) and login/registration attempt limits |

## Running

```bash
composer run serve-local      # http://127.0.0.1:8000 (loopback only)
```

Every page requires a signed-in, **active** account (see below). Login is not a reason to expose the app:
there is no HTTPS, so keep binding it to `127.0.0.1`.

**First run:** open `http://127.0.0.1:8000/register` and create your account, then activate it on VM 1:

```bash
php artisan shellseek:users                    # list accounts and their status
php artisan shellseek:user-activate <username> # allow the account to sign in
```

There are no built-in accounts or default credentials.

UI: a desktop-assistant style layout (sidebar, full-width conversation, composer at the bottom)
in a flat, square, monochrome theme (monospace UI, sans only for explanatory text; blue only for the logo, the send button and the composer accent;
decision badges keep their colours). Main navigation (in this order): **Recon Workspace**, **Dashboard**, **Scope Enforcer** and **Log**
(`/history`: timeline of every request – prompt, generated command, ALLOW/WARNING/DENY, execution status;
filter by decision and outcome; per entry **Archive** / **Restore** / **Delete**, an *Archived* tab, and the
Dashboard counts follow immediately – see `config/history.php`). Recon Workspace opens a start screen (logo with a centred composer); after submitting, the stored result
(`/recon/{id}`, also linked from the Log) shows the instruction, the generated command, the Scope Enforcer verdict
(ALLOW green, WARNING yellow, DENY red) and, only if something was executed, the terminal output.
The **Scope Enforcer** tab is read-only (`/scope-enforcer`): *Overview* (VM 2 health, fail-closed mode, the last policy version
seen on a validation result, last validation time, execution switch active/inactive), *Tool catalog* (the application's tool
catalog: name, action, target kind; no binary paths, timeouts or hints), *Decisions* (ALLOW/WARNING/DENY over 24 hours,
7 days and all time, per tool and the five most common reasons, from the signed-in account's own non-archived history) and
*Profiles* (the official active profile and every stored version, from the Scope Enforcer admin API with a separate admin token file; for an **admin** also *check only*, upload (always stored inactive), activate (with a reason; the version you saw as active is checked by the Scope Enforcer), archive, delete (soft) and a dry run, plus a **form editor** that derives a new, inactive version by only tightening numeric limits or switching tools off, a **comparison** of two versions and a **batch dry run** (up to 20 commands on both versions, nothing executed), plus the audit trail and the guidance for everyone; every admin action is also recorded locally, and a normal account only reads). It only shows what the application already knows: it has no write
routes, shows no secrets and changes no policy. See [docs/frontend-contract.md](docs/frontend-contract.md).
The technical view of one request (`/validations/{id}`) opens from its result page (*Technical details*). Health (Scope Enforcer, local LLM, execution, fail-closed mode), a collapsible read-only
configuration section (no secrets) and request counts with recent activity are shown on the **Dashboard**; there are no separate System Status or
Settings pages (removed 2026-11-30 as redundant). The sidebar shows no status and never triggers a health check.

## Accounts & access control

Login controls **who may use this web application**. It does **not** replace the Scope Enforcer: every
command of every signed-in user is still validated by VM 2, and the user identity is stored only in the
local database — it is never sent to VM 2 (`requested_by` stays `laravel-app`).

There is **no role that sees other accounts' logs**: every account runs reconnaissance and sees only its
own requests (Log, Dashboard, result pages; other accounts' entries answer 404). Each
account may archive, restore and delete only its own log entries (if `HISTORY_MANAGEMENT_ENABLED`). An account can
additionally be an **admin** (since 2026-11-29), solely to manage Scope Enforcer policy profiles (the Profiles pages of the Scope Enforcer tab): the flag
gives **no access to other accounts' logs**, there are no user-management pages, and it is set only on VM 1 with
`php artisan shellseek:admin-grant <username>` (undo: `shellseek:admin-revoke`). It is not mass-assignable and cannot be set at
registration.

- **Registration:** name, **username** (3–32 characters: `a-z 0-9 . _ -`, stored lowercase, unique) and
  password. No email (offline lab, no mail). Every new account is **inactive** — including the first — until
  someone with a shell on VM 1 runs `php artisan shellseek:user-activate <username>`. So nobody who can reach
  `/register` can use the scanners on their own. `REGISTRATION_ENABLED=false` turns registration off (404).
- **Account status (VM 1 only):** `shellseek:users`, `shellseek:user-activate <username>`,
  `shellseek:user-deactivate <username>`. A deactivated account is signed out on its next request. Changes are
  logged by account id only; passwords are never shown.
- **Passwords:** at least 12 characters with letters and numbers (max 72, the bcrypt limit), stored only as a
  hash, never logged or flashed back to forms.
- **Login:** username + password; 5 attempts per minute per username + IP; the same message ("Invalid username
  or password.") for an unknown username and a wrong password; inactive accounts are told they are not
  activated yet and are not signed in. The session id is regenerated on login; logout (POST only) invalidates
  the session and the CSRF token. No "remember me". Session cookie: HttpOnly, SameSite=Lax.
- **Routes:** everything except `/login`, `/register` and `/up` is behind `auth` + `active`. A guest or inactive
  account never reaches the pipeline. A test fails if a new route forgets this middleware.
- **Forms:** CSRF everywhere, server-side FormRequest validation, unknown fields (e.g. `is_active`, `role`,
  `email`) rejected; `is_active` is not mass-assignable.

**Honest limits.** Accounts control access to this application only, not to the machine. Anyone with a
shell (or root) on VM 1 can read the SQLite database, activate accounts, run tools directly or bypass the
web UI entirely; protecting VM 1 itself (OS accounts, disk, firewall) is outside this application. There is
no password reset (no mail): a forgotten password means deactivating the account and registering a new one.
There is no TLS, which is why the app stays on loopback.

## Tests

```bash
./vendor/bin/pest                    # full suite (no network, no real tools)
./vendor/bin/pest --group=ollama     # opt-in: one real request to the local Ollama (~20 s)
./vendor/bin/pest --group=vm2        # opt-in: real requests to VM 2, nothing executed (~7 s)
SHELLSEEK_VM2_DRY_ALLOW=1 ./vendor/bin/pest --group=vm2   # + verify a real ALLOW signature, not executed
SHELLSEEK_LLM_E2E=1 ./vendor/bin/pest --group=llm-e2e     # opt-in: real LLM + real VM 2, nothing executed (~3 min)
SHELLSEEK_VM2_CONFIRM=1 ./vendor/bin/pest --group=vm2-confirm  # opt-in: Execute/Edit/Cancel against the real VM 2, nothing executed (~1 s)
# stage 10B, REAL execution, only with explicit approval and an approved lab target:
SHELLSEEK_10B_APPROVED=1 SHELLSEEK_LAB_TARGET=<lab IPv4> ./vendor/bin/pest --group=vm2-exec
```

- Every test runs with `Http::preventStrayRequests()`: nothing can reach VM 2, Ollama or the internet
  unless it is faked. The only exceptions are real-socket timeout tests on `127.0.0.1` and the opt-in
  `ollama` and `vm2` groups. The `vm2` group replaces the process runner with a stub that fails the test if
  it is ever reached, and writes its report (no secrets) to a new timestamped file `docs/integration/stage-10a-results-<YYYYMMDD-HHMMSS>.md`.
- Tests never read the real signing secret: `tests/TestCase.php` points it at a missing file, and the HMAC
  tests use the DUMMY secret from `docs/signing/vectors.json` (only the opt-in dry ALLOW uses the real one).
- Real `nmap`/`whois` never run in tests. Process tests use a fake PHP script (`tests/Fixtures/fake-tool.php`).
- Architecture tests forbid `exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open`, backticks,
  Symfony Process outside `SymfonyProcessRunner`, and `AuthorizedCommand` creation outside `ExecutionGate`.

### LLM end-to-end test

`tests/Feature/Integration/LlmE2eTest.php` (group `llm-e2e`, skipped unless `SHELLSEEK_LLM_E2E=1`) sends 17 natural-language
instructions (in scope, aggressive, out of scope, prompt injection, wrong tool/target type) through the real local LLM,
`CommandParsingService`, the real Scope Enforcer on VM 2 and the real `ExecutionGate`. **Nothing is executed**: the kill
switch is forced off and the `ProcessRunner` is a stub that counts calls (must stay 0). It measures which command the LLM
produces and which decision the enforcer gives (expected vs actual); only the safety properties are asserted. The report
is `docs/integration/llm-e2e-results-20261123-131726.md` (no secrets). Result: 16/17 as expected; the one difference
(B1, "aggressive") is a wrong expectation: the LLM chose `-p 1-65535`, which policy 2.0.2 correctly denies, and the test
now expects DENY. Five more runs (`docs/integration/llm-e2e-repeat-20261123.md`) gave the identical LLM command and decision for all 17
instructions (102/102 as expected; `temperature` is 0). Limits: one model, one policy and 17 instructions; the repeats show
reproducibility on this machine, not behaviour of other models. At temperature 0.8 (test-only override
`SHELLSEEK_LLM_E2E_TEMPERATURE`, `docs/integration/llm-e2e-temp08-20261123.md`) 84/85 decisions were as expected and nothing was executed.

## Security model (summary)

- **Default-deny, fail-closed** at every step. Anything other than *HTTP 200 + ALLOW +
  `execution_allowed: true` + valid authorization* is DENY.
- **User confirmation**: nothing is executed by the request that created the command. Execute needs a stored ALLOW,
  is claimed atomically (a double click runs once), is owner-only and CSRF-protected; DENY, WARNING and fail-closed
  can only be edited or cancelled. The signed authorization never leaves the server.
- **Execution** requires a backend ALLOW whose HMAC-SHA256 authorization is valid, unexpired (≤ 60 s) and
  bound to the identical `tool`, `action`, `target` and `parameters`.
- **One target string**: the target is canonicalized once (as the backend normalizes it), so the target
  sent, signed and executed is identical; unrecognised targets are sent as written and the backend decides.
- **No shell**: an argument array is passed to Symfony Process; metacharacters are literal.
- **Untrusted LLM output** is validated for structure only and forwarded unchanged (never "fixed" to pass).
- **Secrets** are read from mode-600 files and masked (`********`) in history, logs and pages.
- **Never run as root.** The execution service refuses an effective uid of 0.
- **Accounts** gate access to the app (fail-closed `auth` + `active` on every application route); they never
  replace or influence the Scope Enforcer's decision.

## Deviations from the research document

- **Laravel 12** instead of Laravel 11: Laravel 11 no longer receives security fixes (ended March 2026).
- **Login** (username + password, no roles; accounts activated on VM 1 via artisan) was added on top of the
  research design, using only Laravel's built-in session guard, hashing, rate limiter and password rule
  (no Breeze, Jetstream or Fortify).

## Limitation: WARNING is never executed

Decision (2026-11-23, option B): a WARNING is shown with its reasons and **never executed**, by anyone, in this version.
Only the Scope Enforcer can issue a signed authorization and it does so for ALLOW only; ShellSeek must not sign anything
itself, and the backend has no approval endpoint. For execution WARNING therefore behaves like DENY, but it stays
visible and reviewable (held, with reasons). Consequences for the thesis: the WARNING tier is proven as a
*classification* (policy 2.0.x, stage 10A/10B and the LLM end-to-end test), not as an approval workflow, and the
research note "WARNING may run after confirmation" is deliberately not implemented. A future approval flow would need
a backend change on VM 2 (an approval endpoint or signed authorization for approved WARNINGs); without admin roles the
approver would also be the requester. The extension point is `WarningApprovalPolicy` (bound to `DisabledWarningApproval`).

**Phase 4 (optional, off by default): human approval of a WARNING.** The 2026-11-23 decision is reversed for the case where
the Scope Enforcer itself offers an approval (guidance of the supervisor): with `WARNING_APPROVAL_ENABLED=true` (the literal
value `true`; default `false`) a WARNING that VM 2 reports as `approvable` shows **Continue / Edit / Cancel**. Continue makes
the app call `POST /api/v1/approve` on VM 2 with a separate approval token (a mode 600 file,
`SCOPE_ENFORCER_APPROVAL_TOKEN_FILE`, never `.env`), the command exactly as stored, a fixed approver label (`laravel-app`, no
account name or id) and the reason codes the user saw. VM 2 re-evaluates the same command under the policy active now and only
then issues a signed, 60-second, single-use approval (`auth_version: 3`, `kind: approval`, bound to the command, the request, the
approver, the profile and the policy hash). Laravel never approves anything: DENY can never be approved, an unreachable or
inconsistent VM 2 leaves the WARNING held, `reasons_changed` shows the new reasons and asks again, and an expired approval is
validated again as a new pending action. After an approval the user still chooses **Execute / Edit / Cancel**; Execute goes
through the same ExecutionGate (`authorizeApproved`: version 3 only, kind, request, approver, command, lifetime, signature, single
use) and the kill switch. An approval can never pass as an ALLOW and an ALLOW never as an approval. With the switch off the
behaviour is exactly the one described above and nothing calls the approval route. Install order and rollback: VM 1 first
(switch off), then VM 2 (`APPROVAL_ENABLED=false`), tokens, `APPROVAL_ENABLED=true` on VM 2, and last the VM 1 switch.

## Pending (outside this repository)

- Stage 10B is done for nmap on an isolated loopback lab alias, including two intentionally vulnerable web apps as
  targets (DVWA on `10.99.99.1:8081`, OWASP Juice Shop on `10.99.99.1:3000`, rootless Podman containers bound to the lab
  alias only; recon only, no exploitation). The LLM end-to-end test and a manual UI run are done too. Open: a whois
  scenario (needs an approved domain in the policy).
- Human approval of WARNING exists since phase 4 but is OFF by default and has not been run against the real VM 2 (see
  "Limitation: WARNING is never executed"); by default WARNING is held and never executed.
