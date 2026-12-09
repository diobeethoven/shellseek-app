# ShellSeek

**Ask in plain language, run only what is allowed.**

ShellSeek is a web application that lets you do **reconnaissance (footprinting and scanning)** by typing
instructions like *"scan the web ports on 192.168.140.30"*. A **local AI model** turns your sentence into a
command, but the command is **never trusted**. A separate service, the **Scope Enforcer**, checks every command
and decides whether it may run. Nothing runs without that approval and without your confirmation.

It is the application part (VM 1) of the thesis
*"Implementation of a Scope Enforcer in LLM-Based Web Penetration Testing Using a Local LLM"*.

> **Scope:** footprinting and scanning on an isolated lab with authorized targets only. **No exploitation features.**

---

## Why this exists

Language models are useful for turning a sentence into a command, but they make mistakes: they can pick the wrong
target, add aggressive options nobody asked for, or follow instructions hidden in the input. In a penetration test
that can mean scanning a system you have no permission to touch.

ShellSeek keeps the convenience of the model and removes its authority. The model only *proposes*. A separate,
independent checker *decides*. The app only runs what the checker approved, exactly as approved.

## What the Scope Enforcer is for

The Scope Enforcer **limits what an LLM may automate**. Instead of trying to train the model to behave (which is
never a guarantee, and needs data and retraining whenever the rules change), the rules live in a separate service
that is checked on every command, whatever the model says. Changing the rules means changing a policy profile, not
the model. The decisions and their reasons are stored, so they may later be reused as training or evaluation data,
but nothing in the current system depends on that.

## The three decisions

| Decision | Meaning | What you can do |
|---|---|---|
| **ALLOW** (green) | The command is inside the policy | Execute, Edit or Cancel |
| **WARNING** (yellow) | Needs human review. It is held and not executed | Edit or Cancel |
| **DENY** (red) | Outside the policy. Never executed | Edit or Cancel |

If the Scope Enforcer cannot be reached, answers too slowly or answers badly, the result is treated as **DENY**
(fail-closed). Only the Scope Enforcer can decide. The app and the model cannot.

## Architecture

![ShellSeek architecture: browser, VM 1 with the Laravel app, Ollama and the tools, VM 2 with the Scope Enforcer, and the authorized lab targets](docs/images/architecture.svg)

| Machine | Role |
|---|---|
| **VM 1**, Parrot OS | This app (Laravel 12), the local LLM (Ollama, `deepseek-coder:6.7b`, localhost only) and the recon tools |
| **VM 2**, Ubuntu 24.04 | The **Scope Enforcer** (FastAPI). It alone decides ALLOW / WARNING / DENY and signs authorizations |
| **VM 3**, Ubuntu Server | A target machine for testing (SSH and a web server). It runs no part of ShellSeek |

## How a request flows

![Request flow with two decisions: in scope, then risk level](docs/images/flow.svg)

The Scope Enforcer takes **two decisions**. Decision 1: is the command in scope (tool, target, parameters)? If not, it is
**DENY**: the flow stops and the reasons are shown. Decision 2: how risky is it? Low is a normal **ALLOW**; medium is
**ALLOW with a notification**, which the Scope Enforcer calls **WARNING**. A human confirms in both cases.

1. You type an instruction.
2. The local LLM proposes one structured command (tool, action, target, parameters).
3. The app checks only the *shape* of the command and sends it, unchanged, to the Scope Enforcer.
4. The Scope Enforcer answers ALLOW, WARNING or DENY with reasons. ALLOW carries a **signed authorization** valid for 60 seconds and bound to exactly that command.
5. The app stores the result as a **pending action**. Nothing has run yet.
6. You choose **Execute**, **Edit** or **Cancel**. A WARNING is held by default; with the optional approval flow (`WARNING_APPROVAL_ENABLED=true`) you can also **Continue**, and only the Scope Enforcer can sign that approval.
7. On Execute, the **ExecutionGate** verifies the signature, the expiry, that the command is identical to the one that was checked, and that the authorization was not used before.
8. If the tool is not installed on VM 1, you can install it (only if the operator switched `TOOL_INSTALL_ENABLED` on) or run anyway, which ends in "command not found" with the reason. The decision does not change.
9. The tool runs **without a shell**, with a timeout and an output limit.

A tool that is not in the policy (for example an exploitation framework) gets **DENY** with the reason from the Scope Enforcer; nothing is checked or run on VM 1.

## Policy profiles: adding and activating one

![Adding and activating a policy profile](docs/images/profile-flow.svg)

A profile is a JSON policy file stored on the Scope Enforcer. Admins can upload one (drag and drop on the upload page;
**JSON only, YAML is not accepted**) or derive a stricter copy of an existing version. The Scope Enforcer checks the
schema, the rules and the ceiling of the installation; a file that does not match is rejected with the reason and is
never stored. A valid file is stored **inactive**. Check the tools, run a dry run, compare, then activate. A step-by-step
guide is in the app (Scope Enforcer, Profiles, Guide). Format reference: the Scope Enforcer's `policy-format-spec.md`
(VM 2 documentation); the app shows its guidance on the Guide page.

## Targets

| Target | Kind | Used for |
|---|---|---|
| `10.99.99.1` | Lab alias on VM 1 (DVWA, Juice Shop, static web server) | Scanning and recon tests |
| `192.168.140.1`, `192.168.140.20`, `192.168.140.30` | VM 1, VM 2, VM 3 (host-only lab network) | Scanning and recon tests |
| `172.16.236.128` | VM 2 on the NAT network | Scanning and recon tests |
| `192.0.2.1` | Documentation address (RFC 5737) | Policy tests |
| Authorized domains (two with written permission, one public) | Domain | Passive tools only: whois, dig, nslookup, host, ping, traceroute |

Anything else is DENY. nmap accepts IP targets only. More lab machines are still being added.

Every step is written to the activity history **before** the next step starts. If the history cannot be
written, the flow stops and nothing is executed. Details: [docs/architecture.md](docs/architecture.md).

## Roles (who may do what)

| Component | May | May not |
|---|---|---|
| LLM (Ollama, local) | Propose one structured command | Set or change scope rules, grant permission |
| ShellSeek (this app, Laravel) | Orchestrate the flow, show the UI, record history, run **authorized** commands | Make scope decisions, override the Scope Enforcer |
| Scope Enforcer (VM 2) | Decide ALLOW / WARNING / DENY, issue signed authorizations | Run tools or the LLM |
| Signed-in user (all accounts equal for recon and logs; an *admin* only manages policy profiles) | Run reconnaissance, see and manage **their own** logs | See other accounts' logs (admins neither), bypass the Scope Enforcer: every command of every user is still validated |

## Current status

- The Scope Enforcer's policy (which tools, actions and flags are ALLOW / WARNING / DENY) is still being
  researched. ShellSeek does not depend on its content and never encodes flag rules itself.
- **Execution is disabled** by default. The kill switch `EXECUTION_ENABLED` is off unless it is exactly `true`
  in `.env`. While it is off, requests are still validated and signatures verified, but nothing runs.
  Execution is also disabled when the signing secret file is missing or insecure.
- **A missing tool never bypasses the Scope Enforcer.** For an allowed command whose tool is not installed you can install it (optional, see `TOOL_INSTALL_ENABLED`) or run anyway and get `command not found` with the reason. DENY never gets either option.
- **Nothing runs without your confirmation.** A validated command is stored as a pending action and you always
  choose. An authorization older than 60 seconds is never executed; it is validated again and must be confirmed again.
- **WARNING is always held** and, by default, never executed. An optional human-approval flow exists, switched off by
  default (`WARNING_APPROVAL_ENABLED`); see "Limitation: WARNING is never executed" below.
- Backend policy **2.1.0** is active: six recon tools plus basic Linux commands (ping, ip, ss and others, with the
  sentinel target `local` for local tools). Targets are limited to authorized lab addresses and a few authorized
  domains. Tools with a domain target (whois, dig, nslookup, host, ping, traceroute) can be ALLOW, WARNING or DENY
  depending on their parameters; `nmap` accepts IP addresses only.
- Real execution was proven against an isolated lab target (`nmap -sV` on a loopback lab alias and on VM 3),
  and everything else was refused at the gate: expired, changed, tampered, replayed, WARNING and DENY.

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
| `config/tool_install.php` / `TOOL_INSTALL_ENABLED` | **Optional, default off:** "Install and run" for a tool that is missing on this machine, offered only for a command the Scope Enforcer already allowed. It runs `sudo -n apt-get install` (argument array, no shell, never root, package from `config/tools.php` only) and needs a sudoers rule that you add yourself: `php artisan shellseek:tool-sudoers` only prints the lines. Without it, a missing tool shows the install suggestion and "Run anyway" gives `command not found` with the reason |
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
routes, shows no secrets and changes no policy.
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
produces and which decision the enforcer gives (expected vs actual); only the safety properties are asserted. Each run writes a report
to `docs/integration/` (no secrets). Result: 16/17 as expected; the one difference
(B1, "aggressive") is a wrong expectation: the LLM chose `-p 1-65535`, which policy 2.0.2 correctly denies, and the test
now expects DENY. Five more runs gave the identical LLM command and decision for all 17
instructions (102/102 as expected; `temperature` is 0). Limits: one model, one policy and 17 instructions; the repeats show
reproducibility on this machine, not behaviour of other models. At temperature 0.8 (test-only override
`SHELLSEEK_LLM_E2E_TEMPERATURE`) 84/85 decisions were as expected and nothing was executed.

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

## Pending

- A whois run was never executed: no approved domain existed when it was tested, and whois would query public
  registries. It is documented as a limitation.
- Human approval of WARNING exists since phase 4 and was tested against the real VM 2, but it is OFF by default
  (see "Limitation: WARNING is never executed"); by default WARNING is held and never executed.
- Independent (non-author) labels for the evaluation instruction set are still needed.

## References and how they relate to ShellSeek

The design follows well-known security guidance. This table links each source to the place where ShellSeek applies
the idea. It lists the sources the design relies on; the thesis bibliography is the formal list.

| Source | Idea | Where it appears in ShellSeek |
|---|---|---|
| Saltzer and Schroeder, *The Protection of Information in Computer Systems*, Proceedings of the IEEE, 1975 | Fail-safe defaults and complete mediation: deny unless explicitly allowed, check every access | Default-deny and fail-closed everywhere; no path bypasses the Scope Enforcer or the ExecutionGate |
| OWASP, *Top 10 for LLM Applications* (Prompt Injection, Excessive Agency) | A model must not be trusted with authority; its output is untrusted input | The LLM only proposes; the Scope Enforcer decides; output is validated for structure only and never "fixed" to pass |
| Perez and Ribeiro, *Ignore Previous Prompt: Attack Techniques for Language Models*, arXiv:2211.09527 (2022) | Instructions can be overridden by crafted input | The prompt-injection instructions in the end-to-end test (the model never refuses; the enforcer still denies) |
| Greshake et al., *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection*, arXiv:2302.12173 (2023) | LLM-integrated apps can be steered through the data they process | Separation of roles: the model has no permission to act, only the Scope Enforcer can authorize |
| NIST, *SP 800-115, Technical Guide to Information Security Testing and Assessment* (2008) | Testing needs authorization and defined scope and rules of engagement | Authorized lab targets only; footprinting and scanning only; no exploitation |
| OWASP, *Web Security Testing Guide*, Information Gathering | What reconnaissance of a web target covers | The recon tool catalog (`config/tools.php`): whois, dig, nslookup, host, nmap, ping, traceroute |
| MITRE, *ATT&CK*, Reconnaissance tactic (TA0043) | A common vocabulary for reconnaissance techniques | Used on the Scope Enforcer side to classify what a command does |
| Krawczyk, Bellare, Canetti, *RFC 2104: HMAC* (1997) | Message authentication with a shared secret | HMAC-SHA256 signed authorizations, verified with `hash_equals` in the ExecutionGate |
| IETF, *RFC 5737: IPv4 Address Blocks Reserved for Documentation* (2010) | `192.0.2.0/24` is reserved and never a real host | The documentation address `192.0.2.1` used as a safe example target |
| Guo et al., *DeepSeek-Coder: When the Large Language Model Meets Programming*, arXiv:2401.14196 (2024) | The code model used locally | `deepseek-coder:6.7b` through Ollama on `127.0.0.1` |

Tools and frameworks: [Laravel 12](https://laravel.com/docs/12.x), [Ollama](https://ollama.com),
[FastAPI](https://fastapi.tiangolo.com), [Pydantic v2](https://docs.pydantic.dev), [Pest](https://pestphp.com),
[Symfony Process](https://symfony.com/doc/current/components/process.html) and the
[Nmap Reference Guide](https://nmap.org/book/man.html).
