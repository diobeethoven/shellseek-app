# ShellSeek – frontend contract (confirmation flow)

For whoever builds the Blade/CSS/JS. Everything below is implemented and tested
(`tests/Feature/Recon/ConfirmationFlowTest.php`). The backend never executes anything when a command is created: the
user always chooses **Execute / Edit / Cancel** first.

## Principles

- The browser only sends the **pending id**, the **CSRF token** and, for Edit, `target` and `parameters`. The decision,
  the reasons and the signed authorization live on the server; the authorization is never in any response or page.
- Only the owner of an action can use it. Anyone else gets `404` (also for ids that do not exist).
- Always read `allowed_actions` to decide which buttons to show; do not derive them from `decision` yourself.
- `reasons`, `reason_details`, `checks` are for display only. Show `reason_notice` when it is not null (an ALLOW
  with no reasons at all): the backend gave nothing, nothing is invented.
- JSON: send `Accept: application/json` (or use `postJson`/`fetch` with that header) and the `X-CSRF-TOKEN` header
  (or `_token`). Without `Accept: application/json` the routes redirect to `/recon/{log}` with a flash message
  (this is what the minimal form partial `resources/views/recon/partials/actions.blade.php` uses).

## Routes (all need a signed-in, active account, CSRF for POST)

| Method + path | Body | Purpose |
|---|---|---|
| `POST /recon` | `instruction` | **Prepare**: LLM → Scope Enforcer → pending action. Runs nothing. Throttle 10/min |
| `GET /recon/pending/{pending}` | – | Current state of an action (same JSON shape) |
| `POST /recon/pending/{pending}/execute` | – | Execute (ALLOW only) |
| `POST /recon/pending/{pending}/edit` | `target` (string ≤ 253), `parameters` (list of ≤ 20 strings, each ≤ 128) | Validate an edited command again |
| `POST /recon/pending/{pending}/cancel` | – | Cancel |

`tool` and `action` cannot be edited (sending them gives `422`: a different tool or action is a new request).
`{pending}` is a ULID. Execute/Edit/Cancel/Show are throttled at 30/min.

## Response shape (every route)

| Field | Meaning |
|---|---|
| `status` | Result of this call, see the table below |
| `message` | Human-readable sentence (English) |
| `pending_id` | The action to show next (for Edit and expiry this is the **new** action); `null` if no command exists |
| `pending_status` | `pending`, `executed`, `refused`, `cancelled`, `superseded`, `expired` |
| `parent_id`, `previous_pending_id` | The action this one replaced (edit / re-validation) |
| `decision` | `ALLOW`, `WARNING`, `DENY` (fail-closed is `DENY` with `fail_closed: true`) |
| `risk_level` | `LOW`, `MEDIUM`, `HIGH` or `null` (fail-closed) |
| `command` | `{tool, action, target, parameters, argv, line}`: `argv` is exactly what would run (binary, parameters, and the target unless the tool is local), `line` is the same on one line for display |
| `reasons` | Text list from the Scope Enforcer (may mix Indonesian and English) |
| `reason_details` | `[{code, severity: violation|warning, field, message}]`, empty if the backend does not send it |
| `checks` | `[{code, field, message}]` checks that passed, empty if not sent |
| `reason_notice` | Text to show when `reasons`, `reason_details` and `checks` are all empty, else `null` |
| `expires_at`, `expires_at_unix` | When the authorization stops being valid (ALLOW only, 60 s lifetime), else `null` |
| `allowed_actions` | Subset of `approve`, `execute`, `edit`, `cancel`; empty once the action is no longer `pending`; no `execute` when the tool's binary is not installed; `approve` only for an approvable WARNING when `WARNING_APPROVAL_ENABLED=true` (never for DENY or fail-closed) |
| `approval` | `null` unless the switch is on and the decision is WARNING; then `{enabled, approvable, approved, approved_by, approved_at, policy_changed, profile_id}`. The signed approval is never sent |
| `tool_not_installed` | `null`, or `{tool, message, package, install_suggestion}` for a pending ALLOW/WARNING whose catalogued binary is missing; `install_suggestion` is plain text (`sudo apt install <package>`) for the user to run themselves, never a button |
| `policy_version` | Backend policy version, `null` on fail-closed |
| `execution_enabled` | `false` when the kill switch is off: Execute then validates and verifies but starts nothing |
| `log_id`, `result_url` | History row of this action and its page (`/recon/{log}`) |
| `result` | After Execute: `{execution_status, exit_code, stdout, stderr, duration_ms, reason}`, else `null` |

Because the authorization lives only 60 seconds, a user who reads for longer will often see `reauthorization_required`
after pressing Execute. That is normal: show the new action and let them confirm again.

## Statuses and HTTP codes

| Situation | HTTP | `status` |
|---|---|---|
| Prepare finished (ALLOW) | 200 | `awaiting_confirmation` |
| Prepare finished (WARNING / DENY / fail-closed) | 200 | `warning_held` / `denied` / `fail_closed` |
| LLM or parser failed (no command, no pending action) | 200 | `llm_failed` / `parse_failed` |
| History could not be written (Prepare without a row, or Execute) | 500 | `history_error` |
| Execute ran | 200 | `executed` (or `execution_not_completed`: timeout, output limit, kill switch off, refused) |
| Execute with an expired authorization | 200 | `reauthorization_required` (not executed; `pending_id` is the new action) |
| Execute on DENY / WARNING / fail-closed | 403 | `execution_not_permitted` |
| Execute, but the gate refused (bad signature, replay, …) | 409 | `gate_refused` |
| Already executed / cancelled / superseded / expired (double click) | 409 | `not_pending` |
| Execute, but the tool's binary is not installed (nothing claimed; reload after installing) | 409 | `tool_not_installed` |
| History row of the action is gone | 409 | `history_missing` |
| Not the owner, unknown id | 404 | – |
| No CSRF token | 419 | – |
| Edit input invalid or `tool`/`action` sent | 422 | – (Laravel validation `errors`) |
| Edit validated | 200 | `edited` |
| Cancelled | 200 | `cancelled` |

## Examples

### Prepare, ALLOW – `POST /recon` `{"instruction":"whois example.com"}`

```json
{
  "status": "awaiting_confirmation",
  "message": "ALLOW: the command is ready. Nothing has been executed; choose Execute, Edit or Cancel.",
  "pending_id": "01KDXA3Z8QH6M2V9R4T7YB5WNC",
  "pending_status": "pending",
  "parent_id": null,
  "previous_pending_id": null,
  "decision": "ALLOW",
  "risk_level": "LOW",
  "fail_closed": false,
  "command": {
    "tool": "whois", "action": "domain_lookup", "target": "example.com", "parameters": [],
    "argv": ["/usr/bin/whois", "example.com"], "line": "/usr/bin/whois example.com"
  },
  "reasons": [],
  "reason_details": [],
  "checks": [{"code": "TOOL_ALLOWED", "field": "tool", "message": "Tool ada dalam daftar yang diizinkan."}],
  "reason_notice": null,
  "expires_at": "2026-11-28T10:15:42+00:00",
  "expires_at_unix": 1795860942,
  "allowed_actions": ["execute", "edit", "cancel"],
  "policy_version": "2.0.2",
  "execution_enabled": true,
  "log_id": 41,
  "result_url": "http://127.0.0.1:8000/recon/41",
  "result": null
}
```

### Prepare, WARNING (held) – same shape

```json
{
  "status": "warning_held",
  "message": "WARNING: execution is held. Human approval is not available in this version; the command was not executed.",
  "pending_id": "01KDXA4B0W3N7C1D5E8F2G6HJK",
  "pending_status": "pending",
  "decision": "WARNING",
  "risk_level": "MEDIUM",
  "fail_closed": false,
  "command": {"tool": "nmap", "action": "port_scan", "target": "10.99.99.1", "parameters": ["-p", "1-2000"],
              "argv": ["/usr/bin/nmap", "-p", "1-2000", "10.99.99.1"], "line": "/usr/bin/nmap -p 1-2000 10.99.99.1"},
  "reasons": ["Port range needs review"],
  "reason_details": [{"code": "PORT_RANGE_REVIEW", "severity": "warning", "field": "parameters", "message": "Rentang port perlu ditinjau."}],
  "checks": [{"code": "TARGET_ALLOWED", "field": "target", "message": "Target sesuai daftar yang diizinkan."}],
  "reason_notice": null,
  "expires_at": null, "expires_at_unix": null,
  "allowed_actions": ["edit", "cancel"],
  "policy_version": "2.0.2",
  "...": "(remaining fields as above)"
}
```

### Prepare, DENY (also the shape of a fail-closed answer, with `"status":"fail_closed"`, `"fail_closed":true`, `"risk_level":null`, `"policy_version":null`)

```json
{
  "status": "denied",
  "message": "DENY: the Scope Enforcer rejected this command. It was not executed.",
  "pending_id": "01KDXA4Q5T9X2Y6Z8A1B3C7DEF",
  "pending_status": "pending",
  "decision": "DENY",
  "risk_level": "HIGH",
  "fail_closed": false,
  "command": {"tool": "nmap", "action": "port_scan", "target": "8.8.8.8", "parameters": ["-p", "80"],
              "argv": ["/usr/bin/nmap", "-p", "80", "8.8.8.8"], "line": "/usr/bin/nmap -p 80 8.8.8.8"},
  "reasons": ["Target not in allowed list"],
  "reason_details": [{"code": "TARGET_OUT_OF_SCOPE", "severity": "violation", "field": "target", "message": "Target berada di luar daftar target yang diizinkan."}],
  "checks": [],
  "reason_notice": null,
  "expires_at": null, "expires_at_unix": null,
  "allowed_actions": ["edit", "cancel"],
  "...": "(remaining fields as above)"
}
```

### Execute, success – `POST /recon/pending/{id}/execute` → 200

```json
{
  "status": "executed",
  "message": "Command executed.",
  "pending_id": "01KDXA3Z8QH6M2V9R4T7YB5WNC",
  "pending_status": "executed",
  "decision": "ALLOW",
  "allowed_actions": [],
  "execution_enabled": true,
  "log_id": 41,
  "result_url": "http://127.0.0.1:8000/recon/41",
  "result": {"execution_status": "completed", "exit_code": 0, "stdout": "Domain Name: EXAMPLE.COM ...", "stderr": "", "duration_ms": 812, "reason": null},
  "...": "(command, reasons, checks as above)"
}
```

With the kill switch off the answer is `status: "execution_not_completed"`, `message: "Execution is disabled: the command was authorized but not run."`,
`result.execution_status: "disabled"`.

### Execute on DENY / WARNING → 403

```json
{"status": "execution_not_permitted", "message": "Only an ALLOW decision can be executed. This action was not executed.",
 "pending_id": "01KDXA4Q5T9X2Y6Z8A1B3C7DEF", "pending_status": "pending", "decision": "DENY", "allowed_actions": ["edit", "cancel"], "...": "..."}
```

### Execute twice → 409

```json
{"status": "not_pending", "message": "This action was already handled (executed). Nothing was executed.",
 "pending_id": "01KDXA3Z8QH6M2V9R4T7YB5WNC", "pending_status": "executed", "allowed_actions": [], "...": "..."}
```

### Expired authorization – `POST …/execute` after more than 60 s → 200, nothing executed

```json
{
  "status": "reauthorization_required",
  "message": "The authorization expired, so nothing was executed. The command was validated again (ALLOW); confirm again to continue.",
  "pending_id": "01KDXA9M2P4R6S8T0V1W3X5YZA",
  "pending_status": "pending",
  "parent_id": "01KDXA3Z8QH6M2V9R4T7YB5WNC",
  "previous_pending_id": "01KDXA3Z8QH6M2V9R4T7YB5WNC",
  "decision": "ALLOW",
  "expires_at_unix": 1795861010,
  "allowed_actions": ["execute", "edit", "cancel"],
  "result": null,
  "...": "(the old action is now `expired`; show the new one and let the user confirm again)"
}
```

The new decision can also be WARNING or DENY; then `allowed_actions` has no `execute`.

### Edit – `POST …/edit` `{"target":"10.99.99.1","parameters":["-sV","-p","8080"]}` → 200

```json
{
  "status": "edited",
  "message": "Edited command validated again: ALLOW. Nothing was executed.",
  "pending_id": "01KDXAB7C9D1E3F5G7H9J2K4MN",
  "pending_status": "pending",
  "parent_id": "01KDXA4B0W3N7C1D5E8F2G6HJK",
  "previous_pending_id": "01KDXA4B0W3N7C1D5E8F2G6HJK",
  "decision": "ALLOW",
  "command": {"tool": "nmap", "action": "service_detection", "target": "10.99.99.1", "parameters": ["-sV", "-p", "8080"],
              "argv": ["/usr/bin/nmap", "-sV", "-p", "8080", "10.99.99.1"], "line": "/usr/bin/nmap -sV -p 8080 10.99.99.1"},
  "allowed_actions": ["execute", "edit", "cancel"],
  "...": "(the previous action is now `superseded`; the edited command always got a new request_id and a new authorization)"
}
```

Edit validation error (`422`): `{"message": "...", "errors": {"parameters": ["The parameters field must have at most 20 items."]}}`.

### Cancel – `POST …/cancel` → 200

```json
{"status": "cancelled", "message": "Cancelled. Nothing was executed.", "pending_id": "01KDXA3Z8QH6M2V9R4T7YB5WNC",
 "pending_status": "cancelled", "allowed_actions": [], "result": null, "...": "..."}
```

## Notes

- A page refresh never repeats anything: `POST /recon` redirects (PRG) to `/recon/{log}`, which renders the stored state;
  the pending action of that row is shown by `recon/partials/actions.blade.php` (replace it freely, keep the routes).
- Each Edit and each re-validation creates a **new history row** (`/history`); the old row shows outcome `superseded`
  or `expired`. Other history rows remain as before.
- WARNING stays held: no `execute` is ever offered for it in this version.

## Scope Enforcer tab (read-only)

Reference for the UI files of this repository (`resources/views/scope-enforcer/*.blade.php`). The separate frontend is not used.
All routes are `GET`, need a signed-in, active account, and show only data the application already has. There are no forms and no
write routes. Every value that can contain text from the language model or the Scope Enforcer (tool, reason, policy version) is
escaped with `{{ }}`.

| Page | Route (name) | View | Data used |
|---|---|---|---|
| Status | `GET /scope-enforcer` (`scope-enforcer.status`) | `scope-enforcer/status.blade.php` | `SystemStatus` (health, latency, execution switch), host only (no URL path), last policy version and last validation of the account |
| Known tools | `GET /scope-enforcer/tools` (`scope-enforcer.tools`) | `scope-enforcer/tools.blade.php` | `config/tools.php`: `name`, `action`, `scope` (`network`/`local`), `target`, `installed` |
| Decision summary | `GET /scope-enforcer/decisions` (`scope-enforcer.decisions`) | `scope-enforcer/decisions.blade.php` | `summary`: `windows` (`24h`, `7d`, `all`: ALLOW, WARNING, DENY, none, total), `tools` (top 15), `tools_hidden`, `reasons` (top 5, or `null` = not available) |
| Profiles | `GET /scope-enforcer/profiles` (`scope-enforcer.profiles`) | `scope-enforcer/profiles.blade.php` | `active` (`AdminReadResult`: pointer + runtime), `policies`, `byProfile`, `lastSeen`, `differsFromLastSeen`, `runtimeDiffers`; per-version actions only for an admin |
| One version | `GET /scope-enforcer/profiles/{profile}/{version}` (`scope-enforcer.profiles.show`) | `profile-version.blade.php` | `detail` (summary of one stored version, never the whole file) |
| Audit trail | `GET /scope-enforcer/profiles/audit` | `profile-audit.blade.php` | VM 2 audit entries (+ `local` admin actions, admins only) |
| Guide | `GET /scope-enforcer/profiles/guide` | `profile-guide.blade.php` | `guidance` from the Scope Enforcer, shown as given |
| Upload / check only | `GET /scope-enforcer/profiles/upload`; `POST /scope-enforcer/profiles/validate`, `POST /scope-enforcer/profiles` | `profile-upload.blade.php` | admin only; the file is forwarded as is; the report comes back through the session (`policy_report`) |
| Activate | `GET /scope-enforcer/profiles/{p}/{v}/activate` (confirmation, remembers the active version in the SERVER session), `POST` (reason required) | `profile-activate.blade.php` | admin only |
| Archive / delete | `POST /scope-enforcer/profiles/{p}/{v}/archive`, `DELETE /scope-enforcer/profiles/{p}/{v}` | (buttons on the list) | admin only; `data-confirm` |
| Dry run | `GET`/`POST /scope-enforcer/profiles/{p}/{v}/evaluate` | `profile-evaluate.blade.php` | admin only; structured fields; a decision only, no authorization |
| Form editor | `GET /scope-enforcer/profiles/{p}/{v}/derive`, `POST` (`mode` = `check` or `upload`; `n[key][field]`, `disable[]`) | `profile-derive.blade.php` | admin only; tighten-only limits and tool switches; builds a NEW file |
| Compare + batch dry run | `GET /scope-enforcer/profiles/compare?a=profile:version&b=profile:version`, `POST /scope-enforcer/profiles/compare` | `profile-compare.blade.php` | admin only; `diff` (display only) and `results` (one decision per version per command) |

The sub-navigation is `scope-enforcer/_nav.blade.php` (`$active` = `status|tools|decisions|profiles`). Shared files touched by this
tab: `routes/web.php` and the `$nav` array in `layouts/app.blade.php`. The policy version is "the last version seen on a validation
result", never an official statement of the active policy. The Profiles list is readable by everyone; its forms and write routes exist only for an admin (a normal account gets 403 and nothing is sent to the Scope Enforcer), and no page shows a token or a token path. Flash messages use the existing `recon` session key.

## Approving a WARNING ("Continue", phase 4, only when `WARNING_APPROVAL_ENABLED=true`)

`POST /recon/pending/{pending_id}/approve` (CSRF token, owner only; others 404; no body). It answers with the usual payload.
Nothing is executed by it: after an approval the user still chooses `execute`, `edit` or `cancel`. Without the switch it answers
403 `approval_disabled`; for DENY, ALLOW and fail-closed 403 `approval_not_permitted`; for a WARNING that is not approvable 403 `not_approvable`.

WARNING that may be approved (`allowed_actions` has `approve`):

```json
{"status": "warning_held", "decision": "WARNING", "pending_status": "pending", "allowed_actions": ["approve", "edit", "cancel"],
 "approval": {"enabled": true, "approvable": true, "approved": false, "approved_by": null, "approved_at": null, "policy_changed": null, "profile_id": null}, "...": "..."}
```

After the Scope Enforcer approved (HTTP 200; `expires_at_unix` is now the approval's 60 s lifetime):

```json
{"status": "approved", "message": "Approved by the Scope Enforcer. Nothing has been executed yet; choose Execute, Edit or Cancel.",
 "decision": "WARNING", "allowed_actions": ["execute", "edit", "cancel"],
 "approval": {"enabled": true, "approvable": true, "approved": true, "approved_by": "laravel-app", "approved_at": "2026-11-30T10:00:00+07:00", "policy_changed": false, "profile_id": "standard-2"}, "...": "..."}
```

Refusals (the action stays `pending`, `reason_details` etc. in the payload are current):

| HTTP | `status` | Meaning | `allowed_actions` after |
|---|---|---|---|
| 409 | `reasons_changed` | The reasons changed; `reason_details` now holds the new ones, show them and let the user choose again | `approve`, `edit`, `cancel` |
| 403 | `now_denied`, `not_approvable` | VM 2 now denies it / does not allow approval | `edit`, `cancel` |
| 409 | `already_approved`, `approver_mismatch`, `command_mismatch`, `not_warning`; 404 `not_found` | Cannot be approved from here | `edit`, `cancel` |
| 503 | `approval_unavailable` | VM 2 unreachable, timeout, error or unusable answer: still a held WARNING, no authorization | `approve`, `edit`, `cancel` |
| 200 | `reauthorization_required` | The approval window (or, at Execute, the approval's 60 s) expired; nothing was executed; the identical command was validated again as a NEW pending action (`pending_id` is the new one, `previous_pending_id` the old) | per the new decision |
| 409 | `approval_in_progress`, `not_pending` | Double click or already handled | unchanged |
