# ShellSeek — feature overview

ShellSeek is a web application for LLM-assisted **footprinting and scanning** in an isolated lab. A user types an instruction in
natural language; a local LLM turns it into a structured command; an independent **Scope Enforcer** (VM 2) decides whether that command
may run. The LLM is never trusted. There are no exploitation features.

Policy content lives on VM 2 and is not final; this page describes what the application does, not which tools or flags a given policy allows.

## 1. Request flow

| Feature | What it does |
|---|---|
| Natural-language input | The user writes an instruction in English or Indonesian in the Recon Workspace. |
| Local LLM | `deepseek-coder:6.7b` through Ollama on `127.0.0.1` (loopback only). It returns a structured command `{tool, action, target, parameters}` and nothing else. |
| Structure-only parsing | The command is checked for shape only. It is never "fixed" to pass; unknown tools are still sent so the backend can DENY them. |
| Canonical target | The target is normalised exactly as the backend does, so the value that is sent, signed and executed is the same. |
| Scope Enforcer decision | VM 2 is the only source of **ALLOW / WARNING / DENY**. Laravel treats anything other than a valid ALLOW as DENY. |
| User always chooses | A validated command becomes a stored pending action. Nothing runs until the user presses Execute. |
| Execute / Edit / Cancel | ALLOW offers all three. WARNING and DENY offer only Edit and Cancel (plus Continue when WARNING approval is on). |
| Edit | Changes only `target` and `parameters` (never the tool or action), with no LLM, and is validated again with a new request id. The old action becomes `superseded`. |
| Expired authorization | An authorization older than 60 s is not executed; it is validated again as a new pending action. |

## 2. Safety controls

| Feature | What it does |
|---|---|
| Fail-closed everywhere | VM 2 unreachable, timeout, bad JSON, 401/413/500 or a bad signature all mean DENY, shown as "treated as DENY". |
| Signed authorizations | HMAC-SHA256 over the exact command, 60 s lifetime. Formats v1 and v2 (bound to the policy profile and hash) are accepted; v3 is used only for approvals. |
| ExecutionGate | Verifies decision, signature, expiry, that the command to run equals the command that was checked, and that the request id was not used before (single use). |
| No shell | Tools run as an executable plus an argument array (Symfony Process), with a minimal environment, a timeout and a 1 MB output cap. Enforced by an architecture test. |
| Execution kill switch | `EXECUTION_ENABLED` (default off). Off means the flow still validates and verifies, but no process starts. |
| Optional WARNING approval | `WARNING_APPROVAL_ENABLED` (default off). Only VM 2 can issue the signed approval; DENY can never be approved; Execute still needs the gate. |
| Secrets from files only | Token and signing secrets are read from mode-600 files, wrapped in a masked type, never printed, logged or stored in `.env`. |
| Tool availability | A catalogued tool whose binary is missing is not executable; the UI shows a plain-text install suggestion and the app never installs anything. |

## 3. Tools

A provisional catalogue (`config/tools.php`, 23 tools) drives the LLM prompt and the local binary and timeout. It holds no flag policy.

- **Network**: `nmap` (service detection, port scan), `whois`, `dig` / `nslookup` / `host`, `traceroute`, `ping`.
- **Local information** (sentinel target `local`): `ip`, `ss`, `hostname`, `pwd`, `whoami`, `id`, `date`, `uptime`, `uname`, `df`, `free`, `ifconfig`, `arp`, `netstat`, `route`.
- The tool version is stored with each executed run for audit.

## 4. Web interface

Dark, monochrome, responsive Blade pages with plain CSS and JS (no SPA, no CDN). Main navigation: Recon Workspace, Dashboard, Log, Scope Enforcer.

| Page | Content |
|---|---|
| **Recon Workspace** (`/recon`) | Terminal-style start screen, conversation view, command, validation checks and reasons, terminal output, and the Execute / Edit / Cancel / Continue buttons. |
| **Dashboard** (`/`) | Health of the Scope Enforcer and Ollama, execution switch, decision counts and ratio, recent requests, and a collapsible read-only configuration section (endpoints, timeouts, switches, secret-file presence and mode; never secret contents). There are no separate System Status or Settings pages. |
| **Log** (`/history`) | Timeline with decision and outcome filters. Archive, restore and permanent delete of your own entries; running requests are locked. |
| **Validation Results** (`/validations`) | Technical view of each validation, including policy version, profile and hash. |
| **Scope Enforcer** (`/scope-enforcer`) | Read-only tabs: Status, Tools (installed yes/no), Decisions (counts per decision, tool and top reasons, own entries only) and Profiles. |

## 5. Accounts and access

- Username and password login (no e-mail), throttled, with session regeneration and no remember-me.
- Registration creates an **inactive** account; it is activated only on VM 1 with `php artisan shellseek:user-activate <username>`.
- Every account sees, archives, restores and deletes **only its own** logs; other accounts' entries return 404. There is no admin page for users or logs.
- An optional `is_admin` flag exists only for policy-profile management (`shellseek:admin-grant` / `admin-revoke`). It gives no access to other accounts' logs.
- No user identity is ever sent to VM 2; the requester label is fixed (`laravel-app`).
- Artisan helpers: `shellseek:users`, `shellseek:user-activate`, `shellseek:user-deactivate`, `shellseek:admin-grant`, `shellseek:admin-revoke`.

## 6. Policy profile management (admin only for writes)

Every signed-in account can read profiles; changes need `is_admin`. Laravel never decides scope: it forwards files byte for byte and VM 2 enforces the schema and the ceiling.

- Read: active profile and runtime state, all stored versions, audit trail, authoring guidance.
- Check-only validation (nothing stored), upload (stored **inactive**, never overwrites), activate (with a reason and a confirmation page that guards against the active version having changed), archive, trash.
- Dry run of a command against any stored version (decision only, nothing executed).
- **Form editor**: derives a new file from a stored version by *tightening* existing numeric limits or switching tools off; it cannot loosen a rule or activate anything.
- **Comparison** of two versions and a **batch dry run** of up to 20 commands on both.
- Every write is recorded locally in `policy_admin_actions` before it is sent; if that row cannot be written, nothing is sent.

## 7. Audit and history

- One `activity_logs` row per request, updated at each stage: instruction, LLM output and timing, parse result, canonical and original target, decision, reasons, checks, policy version, profile and hash, gate result, command argv, stdout, stderr, exit code, duration, tool version, confirmation and approval details.
- Secrets are masked before anything is stored; a history write failure means nothing is executed.
- Structured reasons and checks from VM 2 are shown as received and never rewritten.

## 8. Testing and evaluation

- Pest suite (about 1,070 tests) covering fail-closed behaviour, the gate, signing vectors (v1, v2, v3, `local` target), the flow, access control and documentation.
- Opt-in groups against real services: `ollama`, `vm2`, `vm2-exec`, `vm2-confirm`, `vm2-approval`, `llm-e2e` and `profile-eval`. Real execution only with the user's approval.
- Evaluation harnesses record expected versus actual decisions with the label source; the per-profile run dry-runs the same LLM commands on every stored policy version without executing anything.

## 9. Not included (by design)

No exploitation features, no automatic execution, no password reset or TLS (the app stays on `127.0.0.1`), no shared multi-user log view, and no policy content in Laravel code.
