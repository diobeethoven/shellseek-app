# Stage 10B plan — real execution against the approved lab target

Status: **run on 23 Nov 2026 (rounds at 11:07 and 11:13 WIB); results in `stage-10b-results-*.md`.** Lab = alias `10.99.99.1/32` on `lo` + `python3 -m http.server 8080` (not Docker), backend policy 2.0.2. **Section 3 below is OBSOLETE: it builds a v1 policy (1.0.2) and would overwrite policy v2. Do not run it; edit `engagement.allowed_targets` in the v2 file instead.** Original status: **prepared, not run.** Blocked until the lab target exists and is approved.

Stage 10A proved, against the real Scope Enforcer, that every non-ALLOW is refused and that a real ALLOW
signature verifies — without executing anything. Stage 10B closes the loop: an ALLOW for an approved lab
target is actually executed, and expired or modified authorizations are not.

## 1. Preconditions (all required)

| # | Precondition | Who / where | Check |
|---|---|---|---|
| 1 | Lab target running (DVWA or OWASP Juice Shop) on an **isolated** network, owned by the project | Dio | Reachable from VM 1 only on the lab network |
| 2 | Its IPv4 address decided (never guessed) | Dio | Written down in this file (§6) |
| 3 | Backend policy updated: placeholder `192.0.2.1` replaced by the lab IP (policy `1.0.2`, §3) | Dio on VM 2 (sudo) | `GET /health` = 200 `ok` |
| 4 | Stage 10A re-run green under the new policy | VM 1 | `./vendor/bin/pest --group=vm2` |
| 5 | Explicit approval for real execution | Dio | `SHELLSEEK_10B_APPROVED=1` on the command line of that one run |

## 2. Lab target — recommended setup

| Option | Isolation | Cost | Recommendation |
|---|---|---|---|
| **A. Third VMware VM on Host-Only `vmnet1` (192.168.140.0/24)** with DVWA/Juice Shop (e.g. in Docker inside that VM) | Host-Only, no NAT/internet needed at scan time; same network as VM 1 and VM 2 | One extra VM (≈ 1–2 GB RAM, a few GB disk) | **Recommended**: matches the research topology; the target is a separate machine |
| B. Docker on VM 1 (Parrot) | Docker bridge, local to VM 1 | Installs Docker on VM 1 (system change, ≈ 1 GB) | Possible, but mixes the tester and the target on one host |
| C. Docker on VM 2 | — | — | **Not recommended**: VM 2 must stay an independent validator |

Ports: DVWA usually listens on 80, Juice Shop on 3000. Use the real port(s) in `SHELLSEEK_LAB_PORTS`.

**whois (scenario 2):** whois queries public registries over the internet; an isolated lab domain has no
registry entry. Scenario 2 needs a real, authorized domain added to the policy as a `domain` target
(passive lookup only). If no such domain is approved, scenario 2 stays skipped and this is documented.

## 3. Policy update on VM 2 (Dio, as `enforcer`)

Start from the active policy 1.0.1 (`~/scope_rules.translated.json`, SHA-256 `1ee9ac54…ed73ec`):

```bash
cd ~/scope-enforcer
LAB_IP=<approved lab IPv4> venv/bin/python -I - <<'EOF'
import json, os
p = json.load(open(os.path.expanduser('~/scope_rules.translated.json')))
p['policy_version'] = '1.0.2'
p['allowed_targets'] = [{'type': 'ip', 'value': os.environ['LAB_IP']}]
# optional, only for an approved public domain (scenario 2):
# p['allowed_targets'].append({'type': 'domain', 'value': '<approved-domain>'})
json.dump(p, open(os.path.expanduser('~/scope_rules.1.0.2.json'), 'w'), indent=2, ensure_ascii=False)
EOF
venv/bin/python -I -c "import sys,json,os; sys.path.insert(0,'.'); from app.core.policy import ScopePolicy; ScopePolicy.model_validate(json.load(open(os.path.expanduser('~/scope_rules.1.0.2.json')))); print('VALID')"
```
Expected: `VALID`. Then install exactly as for 1.0.1:

```bash
sudo cp -p /opt/scope-enforcer/app/storage/scope_rules.json /opt/scope-enforcer/app/storage/scope_rules.json.bak-1.0.1
sudo install -o root -g scope-enforcer -m 640 ~/scope_rules.1.0.2.json /opt/scope-enforcer/app/storage/scope_rules.json
sudo systemctl restart scope-enforcer
cp ~/scope_rules.1.0.2.json ~/scope-enforcer/app/storage/scope_rules.json   # keep the dev copy identical
```
Verify from VM 1: `curl -s http://192.168.140.20:8000/health` → `{"status":"ok"}`.
Rollback: copy `scope_rules.json.bak-1.0.1` back and restart.

## 4. Automated run (VM 1, `~/shellseek-app`)

1. Re-run 10A first (no execution): `./vendor/bin/pest --group=vm2`. The in-scope constant
   `VM2_IN_SCOPE` in `tests/Feature/Integration/Vm2ScenarioTest.php` must be updated to the lab IP first.
2. Approved real run (only this invocation enables execution, `.env` is not changed):

```bash
SHELLSEEK_10B_APPROVED=1 SHELLSEEK_LAB_TARGET=<lab IPv4> SHELLSEEK_LAB_PORTS=80 \
  ./vendor/bin/pest --group=vm2-exec
# optional: SHELLSEEK_LAB_DOMAIN=<approved-domain> for scenario 2
```

`tests/Feature/Integration/Vm2ExecutionTest.php` (group `vm2-exec`, excluded by `phpunit.xml`, skipped
without approval and a valid IPv4 target):

| Scenario | What happens | Expected |
|---|---|---|
| 1 nmap ALLOW | `nmap -sV -p <ports> <lab IP>` via real client, HMAC verifier, gate, ExecutionService | ALLOW → authorized → `completed`; argv exact; stdout contains `Nmap scan report for <lab IP>` |
| 2 whois ALLOW | `whois <domain>` (only if a domain is in the policy) | ALLOW → authorized → `completed` |
| 10a expired | gate clock moved to `expires_at` of a real authorization; then one re-validation with a new `request_id` | `expired` refused (not run); fresh validation authorized |
| 10b changed | signed for `-p <ports>`, asked to run `-p 1-65535`; target changed; signature first digit changed | `command_mismatch`, `command_mismatch`, `signature_invalid`; nothing runs |
| 10c switch on | WARNING (`-T 4`) and DENY (`-oN`) with execution enabled | refused `not_allow`; nothing runs |

Report (no secrets): `docs/integration/stage-10b-results-<timestamp>.md` with decision, gate, execution
status, exit code, duration and a 300-character stdout excerpt per scenario.

## 5. Manual run through the UI (evidence for the thesis)

1. VM 1: add `EXECUTION_ENABLED=true` to `.env`, restart `composer run serve-local`.
   Check: System Status shows "Execution switch: On (EXECUTION_ENABLED=true)".
2. Recon Workspace: "scan services on <lab IP> port 80" → ALLOW → executed, output shown.
   Also try one WARNING (`-T 4`) and one DENY (`-A`/`-oN`) instruction for screenshots.
3. **Set `EXECUTION_ENABLED=false` again** and restart. Check: "Execution switch: Off".

## 6. Decisions to record before the run

- Lab target IPv4: _(not decided)_
- Lab port(s): _(not decided)_
- whois domain for scenario 2: _(none approved; scenario 2 skipped)_
- Approved by / date: _(pending)_
