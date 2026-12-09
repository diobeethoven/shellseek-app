<?php

namespace App\Http\Controllers;

use App\Models\PolicyAdminAction;
use App\Services\Execution\ProfileToolSummary;
use App\Services\ScopeEnforcer\AdminActionResult;
use App\Services\ScopeEnforcer\PolicyDiff;
use App\Services\ScopeEnforcer\PolicyEditor;
use App\Services\ScopeEnforcer\ScopeEnforcerAdminClient;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\View\View;
use Throwable;

/**
 * Policy profile pages of the Scope Enforcer tab: read pages for every signed-in account, and the write actions
 * (validate, upload, activate, archive, delete, dry run) only for an admin (`admin` middleware).
 *
 * Laravel never decides scope or validates a policy: files are forwarded as is, and the Scope Enforcer checks the
 * schema, the ceiling and the hash and decides. The profile is activated ONLY by an explicit admin action; the chat
 * and the validation requests have no profile choice. Every write is recorded locally (which admin, what, result)
 * BEFORE it is sent; if that record cannot be written, nothing is sent. Nothing here touches validation, the gate or
 * execution.
 */
class PolicyProfileController extends Controller
{
    private const FILE_KB = 2048;

    public function __construct(
        private readonly ScopeEnforcerAdminClient $admin,
        private readonly PolicyEditor $editor,
        private readonly PolicyDiff $diff,
    ) {}

    // ------------------------------------------------------------------ reads (any signed-in account)

    public function show(string $profile, string $version, ProfileToolSummary $tools): View
    {
        $detail = $this->admin->version($profile, $version);

        return view('scope-enforcer.profile-version', [
            'profile' => $profile,
            'version' => $version,
            'detail' => $detail,
            'active' => $this->admin->active(),
            // tools this version can decide on, compared with the catalog and this machine (display only)
            'toolSummary' => $detail->isOk() ? $tools->summarize($detail->data['runtime_tools'] ?? []) : null,
        ]);
    }

    /**
     * Installs the missing catalogued tools of this version (admin only, only when the operator switched installing on).
     * The result is one notification: how many were already installed, how many are new, how many failed. Packages come from
     * the tool catalog only; no decision changes and nothing is sent to the Scope Enforcer.
     */
    public function installTools(Request $request, string $profile, string $version, ProfileToolSummary $tools): RedirectResponse
    {
        $detail = $this->admin->version($profile, $version);
        if (! $detail->isOk()) {
            return redirect()->route('scope-enforcer.profiles.show', [$profile, $version])
                ->with('recon', $this->flash('warn', 'This version could not be read, so nothing was installed.', 'tools_unavailable'));
        }

        $row = $this->begin($request, 'install_tools', $profile, $version);
        $outcome = $tools->installMissing($detail->data['runtime_tools'] ?? []);
        try {
            $row->forceFill(['result' => $outcome['failed'] === 0 ? 'ok' : 'failed', 'code' => $outcome['failed'] === 0 ? null : 'install_failed'])->save();
        } catch (Throwable $e) {
            Log::error('policy_admin.audit_finish_failed', ['exception' => $e::class]);
        }

        $message = $outcome['installed'].' newly installed, '.$outcome['already'].' already installed, '.$outcome['failed'].' failed'
            .($outcome['unknown'] > 0 ? ', '.$outcome['unknown'].' not known to this application' : '').'.';
        foreach (array_slice($outcome['results'], 0, 5) as $r) {
            if (! in_array($r['status'], ['installed', 'already_installed'], true)) {
                $message .= ' '.$r['tool'].': '.$r['message'];
            }
        }

        return redirect()->route('scope-enforcer.profiles.show', [$profile, $version])
            ->with('recon', $this->flash($outcome['failed'] === 0 ? 'ok' : 'warn', $message, 'tools_installed'));
    }

    public function audit(Request $request): View
    {
        $before = $request->query('before');
        $before = is_string($before) && ctype_digit($before) && strlen($before) <= 12 ? (int) $before : null;
        $isAdmin = $request->user()->isAdmin();

        return view('scope-enforcer.profile-audit', [
            'audit' => $this->admin->audit(25, $before),
            'before' => $before,
            'isAdmin' => $isAdmin,
            // who acted locally: admins only (it names accounts)
            'local' => $isAdmin ? PolicyAdminAction::query()->with('user:id,username')->latest('id')->limit(50)->get() : collect(),
        ]);
    }

    public function guide(): View
    {
        return view('scope-enforcer.profile-guide', ['guidance' => $this->admin->guidance()]);
    }

    // ------------------------------------------------------------------ admin forms (GET)

    public function uploadForm(): View
    {
        return view('scope-enforcer.profile-upload', ['report' => session('policy_report')]);
    }

    /** Confirmation page: it also remembers, on the server, which version the admin saw as active. */
    public function activateForm(Request $request, string $profile, string $version, ProfileToolSummary $tools): View
    {
        $active = $this->admin->active();
        $detail = $this->admin->version($profile, $version);

        $seen = $active->isOk() ? ['profile_id' => $active->data['pointer']['profile_id'], 'version' => $active->data['pointer']['version']] : null;
        if ($active->isOk() && $detail->isOk()) {
            $request->session()->put($this->key($profile, $version), $seen);
        }

        $toolSummary = $detail->isOk() ? $tools->summarize($detail->data['runtime_tools'] ?? []) : null;

        return view('scope-enforcer.profile-activate', compact('profile', 'version', 'active', 'detail', 'toolSummary'));
    }

    public function evaluateForm(string $profile, string $version): View
    {
        return view('scope-enforcer.profile-evaluate', [
            'profile' => $profile,
            'version' => $version,
            'detail' => $this->admin->version($profile, $version),
            'result' => session('policy_eval'),
            'old' => session('policy_eval_input', []),
        ]);
    }

    // ------------------------------------------------------------------ writes (admin, POST/DELETE)

    /** Check a file without storing it. */
    public function validateFile(Request $request): RedirectResponse
    {
        return $this->submitFile($request, 'validate', $this->readUpload($request));
    }

    /** Store a new INACTIVE version. */
    public function upload(Request $request): RedirectResponse
    {
        return $this->submitFile($request, 'upload', $this->readUpload($request));
    }

    /** One path for a file that came from an upload or from the form editor: check only (validate) or store (upload). */
    private function submitFile(Request $request, string $kind, string $raw, ?string $reason = null): RedirectResponse
    {
        $row = $this->begin($request, $kind, null, null, $reason);
        $result = $kind === 'upload' ? $this->admin->upload($raw) : $this->admin->validateFile($raw);
        $this->finish($row, $result, $result->data['sha256'] ?? null, $result->data['profile_id'] ?? null, $result->data['version'] ?? null);

        if ($kind === 'upload' && $result->isOk() && is_string($result->data['profile_id'] ?? null) && is_string($result->data['version'] ?? null)) {
            return redirect()->route('scope-enforcer.profiles.show', [$result->data['profile_id'], $result->data['version']])
                ->with('recon', $this->flash('ok', 'Uploaded '.$result->data['profile_id'].' '.$result->data['version'].' as an inactive version. Check it and activate it when ready.', 'uploaded'));
        }

        return redirect()->route('scope-enforcer.profiles.upload')->with('policy_report', $this->report($kind, $result));
    }

    // ------------------------------------------------------------------ form editor, comparison, batch dry run

    /** The form editor: tighten a few numbers or switch tools off in a copy of a stored version. */
    public function deriveForm(string $profile, string $version): View
    {
        $doc = $this->admin->document($profile, $version);
        $rules = $doc->isOk() ? $this->editor->editableRules($doc->data['document']) : [];
        $byTool = [];
        foreach ($rules as $rule) {
            $byTool[$rule['tool']][] = $rule;
        }
        ksort($byTool);

        return view('scope-enforcer.profile-derive', [
            'profile' => $profile,
            'version' => $version,
            'doc' => $doc,
            'byTool' => $byTool,
            'tools' => $doc->isOk() ? $this->editor->activeTools($doc->data['document']) : [],
            'deriveErrors' => session('derive_errors', []),
        ]);
    }

    /** Build a NEW file from the base version and either check it or store it as an inactive version. */
    public function derive(Request $request, string $profile, string $version): RedirectResponse
    {
        $data = $request->validate([
            'new_profile_id' => ['required', 'string', 'max:32'],
            'new_version' => ['required', 'string', 'max:12'],
            'description' => ['required', 'string', 'max:400'],
            'mode' => ['required', 'in:check,upload'],
            'n' => ['nullable', 'array', 'max:200'],
            'n.*' => ['array', 'max:6'],
            'n.*.*' => ['nullable', 'string', 'max:24'],
            'disable' => ['nullable', 'array', 'max:60'],
            'disable.*' => ['string', 'max:40'],
        ]);

        $doc = $this->admin->document($profile, $version);
        if (! $doc->isOk()) {
            return redirect()->route('scope-enforcer.profiles.derive.form', [$profile, $version])->with('recon', $this->flash('deny', 'The base version cannot be read: '.$doc->message, $doc->state));
        }

        [$json, $errors] = $this->editor->derive(
            $doc->data['document'], $profile, $version,
            ['profile_id' => $data['new_profile_id'], 'version' => $data['new_version'], 'description' => $data['description']],
            $data['n'] ?? [], array_values($data['disable'] ?? []),
        );
        if ($json === null) {
            return redirect()->route('scope-enforcer.profiles.derive.form', [$profile, $version])->withInput()->with('derive_errors', $errors);
        }
        if (strlen($json) > ScopeEnforcerAdminClient::MAX_UPLOAD_BYTES) {
            return redirect()->route('scope-enforcer.profiles.derive.form', [$profile, $version])->withInput()->with('derive_errors', ['The new file is larger than the Scope Enforcer accepts.']);
        }

        return $this->submitFile($request, $data['mode'] === 'upload' ? 'upload' : 'validate', $json, 'derived from '.$profile.' '.$version);
    }

    /** Two stored versions side by side (a rule-by-rule difference), and the form for the batch dry run. */
    public function compareForm(Request $request): View
    {
        $versions = $this->admin->policies();
        $a = $this->ref($request->query('a'));
        $b = $this->ref($request->query('b'));

        $diff = null;
        $error = null;
        if ($a !== null && $b !== null) {
            $docA = $this->admin->document(...$a);
            $docB = $this->admin->document(...$b);
            if ($docA->isOk() && $docB->isOk()) {
                $diff = $this->diff->compare($docA->data['document'], $docB->data['document']);
            } else {
                $error = ($docA->isOk() ? $docB : $docA)->message;
            }
        }

        return view('scope-enforcer.profile-compare', [
            'versions' => $versions, 'a' => $a, 'b' => $b, 'diff' => $diff, 'error' => $error,
            'results' => session('compare_results'), 'input' => session('compare_input', ''),
        ]);
    }

    /** Dry run of several commands against two versions: where do their decisions differ? Nothing is executed. */
    public function compareEvaluate(Request $request): RedirectResponse
    {
        $data = $request->validate(['a' => ['required', 'string', 'max:100'], 'b' => ['required', 'string', 'max:100'], 'commands' => ['required', 'string', 'max:8000']]);
        $a = $this->ref($data['a']);
        $b = $this->ref($data['b']);
        if ($a === null || $b === null) {
            return back()->withInput()->withErrors(['a' => 'Choose two stored versions.']);
        }

        $commands = [];
        foreach (preg_split('/\R/', $data['commands']) ?: [] as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $parts = preg_split('/\s+/', $line) ?: [];
            if (count($parts) < 3 || count($parts) > 23 || strlen($line) > 600 || array_filter($parts, fn ($x) => strlen($x) > 253) !== []) {
                return back()->withInput()->withErrors(['commands' => 'Each line is: tool action target [parameters...] (at most 20 parameters). Problem near: '.mb_substr($line, 0, 60)]);
            }
            $commands[] = ['tool' => $parts[0], 'action' => $parts[1], 'target' => $parts[2], 'parameters' => array_slice($parts, 3), 'line' => $line];
        }
        if ($commands === [] || count($commands) > 20) {
            return back()->withInput()->withErrors(['commands' => 'Enter 1 to 20 commands, one per line.']);
        }

        $row = $this->begin($request, 'evaluate', $a[0], $a[1], 'compare '.count($commands).' command(s) with '.$b[0].' '.$b[1]);
        $rows = [];
        $allOk = true;
        foreach ($commands as $c) {
            $ra = $this->admin->evaluate($a[0], $a[1], $c['tool'], $c['action'], $c['target'], $c['parameters']);
            $rb = $this->admin->evaluate($b[0], $b[1], $c['tool'], $c['action'], $c['target'], $c['parameters']);
            $allOk = $allOk && $ra->isOk() && $rb->isOk();
            $side = fn (AdminActionResult $r) => ['ok' => $r->isOk(), 'state' => $r->state,
                'decision' => is_string($r->data['decision'] ?? null) ? $r->data['decision'] : null,
                'risk' => is_string($r->data['risk_level'] ?? null) ? $r->data['risk_level'] : null,
                'reason' => $this->strings($r->data['reasons'] ?? null)[0] ?? null];
            $rows[] = ['line' => mb_substr($c['line'], 0, 200), 'a' => $side($ra), 'b' => $side($rb)];
        }
        $row->forceFill(['result' => $allOk ? 'ok' : 'error'])->save();

        return redirect()->route('scope-enforcer.profiles.compare', ['a' => $a[0].':'.$a[1], 'b' => $b[0].':'.$b[1]])
            ->with('compare_results', $rows)->with('compare_input', $data['commands']);
    }

    /** @return array{0: string, 1: string}|null "profile:version" from a query or form value */
    private function ref(mixed $value): ?array
    {
        if (! is_string($value) || preg_match('/\A([a-z0-9][a-z0-9_.\-]{0,63}):([0-9A-Za-z][0-9A-Za-z._+\-]{0,31})\z/', $value, $m) !== 1) {
            return null;
        }

        return [$m[1], $m[2]];
    }

    public function activate(Request $request, string $profile, string $version, ProfileToolSummary $tools): RedirectResponse
    {
        // No reason is asked for. The Scope Enforcer wants 1-200 characters, so a fixed neutral text is sent (and recorded locally).
        $data = ['reason' => 'Activated from the ShellSeek web interface'];
        $key = $this->key($profile, $version);

        // what the admin SAW as active comes from the server-side session, never from the form
        if (! $request->session()->has($key)) {
            return redirect()->route('scope-enforcer.profiles.activate.form', [$profile, $version])
                ->with('recon', $this->flash('warn', 'Open the confirmation page first, so the active version you saw can be checked.', 'confirm_first'));
        }
        $expected = $request->session()->pull($key);

        $row = $this->begin($request, 'activate', $profile, $version, $data['reason']);
        $result = $this->admin->activate($profile, $version, $data['reason'], is_array($expected) ? $expected : null);
        $this->finish($row, $result, $result->data['sha256'] ?? null);

        if ($result->isOk()) {
            $what = ($result->data['action'] ?? 'activate') === 'rollback' ? 'Rolled back to' : 'Activated';

            // Notification only: which tools of the newly active profile exist on this machine. Nothing is installed here.
            $detail = $this->admin->version($profile, $version);
            $note = '';
            if ($detail->isOk()) {
                $sum = $tools->summarize($detail->data['runtime_tools'] ?? []);
                $missing = array_column($sum['missing'], 'tool');
                $note = ' Tools on this machine: '.count($sum['installed']).' of '.$sum['total'].' installed, '.count($missing).' not installed'
                    .($missing !== [] ? ' ('.implode(', ', array_slice($missing, 0, 12)).(count($missing) > 12 ? ', …' : '').')' : '')
                    .($sum['unknown'] !== [] ? ', '.count($sum['unknown']).' not known to this application' : '')
                    .'. Nothing was installed.';
            }

            return redirect()->route('scope-enforcer.profiles')->with('recon', $this->flash($note !== '' && str_contains($note, ' not installed (') ? 'warn' : 'ok', $what.' '.$profile.' '.$version.'.'.$note, 'activated'));
        }

        $message = match ($result->code) {
            'active_changed' => 'The active version changed while you were deciding. Nothing was activated; open the confirmation page again.',
            'already_active' => 'This version is already the active one.',
            default => $this->failure('Could not activate '.$profile.' '.$version, $result),
        };

        return redirect()->route('scope-enforcer.profiles')->with('recon', $this->flash('deny', $message, $result->code ?? $result->state));
    }

    public function archive(Request $request, string $profile, string $version): RedirectResponse
    {
        $row = $this->begin($request, 'archive', $profile, $version);
        $result = $this->admin->archive($profile, $version);
        $this->finish($row, $result);

        return redirect()->route('scope-enforcer.profiles')->with('recon', $result->isOk()
            ? $this->flash('ok', 'Archived '.$profile.' '.$version.'. The audit trail keeps its history.', 'archived')
            : $this->flash('deny', $this->failure('Could not archive '.$profile.' '.$version, $result), $result->code ?? $result->state));
    }

    /** Soft delete (never-active versions only; the Scope Enforcer enforces that). The audit trail stays. */
    public function trash(Request $request, string $profile, string $version): RedirectResponse
    {
        $row = $this->begin($request, 'trash', $profile, $version);
        $result = $this->admin->trash($profile, $version);
        $this->finish($row, $result);

        return redirect()->route('scope-enforcer.profiles')->with('recon', $result->isOk()
            ? $this->flash('ok', 'Deleted '.$profile.' '.$version.' (soft delete). The audit trail stays.', 'trashed')
            : $this->flash('deny', $this->failure('Could not delete '.$profile.' '.$version, $result), $result->code ?? $result->state));
    }

    /** Dry run: a decision for one command under a stored version. No authorization, nothing is executed. */
    public function evaluate(Request $request, string $profile, string $version): RedirectResponse
    {
        $data = $request->validate([
            'tool' => ['required', 'string', 'max:32'],
            'action' => ['required', 'string', 'max:64'],
            'target' => ['required', 'string', 'max:253'],
            'parameters_text' => ['nullable', 'string', 'max:2600'],
        ]);
        $parameters = array_values(array_filter(array_map('trim', preg_split('/\R/', (string) ($data['parameters_text'] ?? '')) ?: []), fn ($l) => $l !== ''));
        if (count($parameters) > 20 || array_filter($parameters, fn ($p) => strlen($p) > 128) !== []) {
            return back()->withInput()->withErrors(['parameters_text' => 'Use at most 20 parameters of at most 128 characters, one per line.']);
        }

        $row = $this->begin($request, 'evaluate', $profile, $version);
        $result = $this->admin->evaluate($profile, $version, $data['tool'], $data['action'], $data['target'], $parameters);
        $this->finish($row, $result);

        return redirect()->route('scope-enforcer.profiles.evaluate.form', [$profile, $version])
            ->with('policy_eval', ['ok' => $result->isOk(), 'state' => $result->state, 'code' => $result->code, 'detail' => $result->detail,
                'decision' => is_string($result->data['decision'] ?? null) ? $result->data['decision'] : null,
                'risk_level' => is_string($result->data['risk_level'] ?? null) ? $result->data['risk_level'] : null,
                'reasons' => $this->strings($result->data['reasons'] ?? null),
                'profile_id' => is_string($result->data['profile_id'] ?? null) ? $result->data['profile_id'] : null,
                'policy_version' => is_string($result->data['policy_version'] ?? null) ? $result->data['policy_version'] : null])
            ->with('policy_eval_input', ['tool' => $data['tool'], 'action' => $data['action'], 'target' => $data['target'], 'parameters_text' => $data['parameters_text'] ?? '']);
    }

    // ------------------------------------------------------------------ helpers

    private function key(string $profile, string $version): string
    {
        return 'policy_activate.'.$profile.'|'.$version;
    }

    /** The uploaded file's raw bytes (forwarded unchanged; the Scope Enforcer validates it). */
    private function readUpload(Request $request): string
    {
        $request->validate(['policy' => ['required', 'file', 'max:'.self::FILE_KB]]);
        $path = $request->file('policy')->getRealPath();
        $raw = is_string($path) ? file_get_contents($path) : false;
        abort_if($raw === false || $raw === '', 422, 'The file could not be read.');

        return $raw;
    }

    /** Local audit row BEFORE the call. If it cannot be written, nothing is sent (fail-closed). */
    private function begin(Request $request, string $action, ?string $profile, ?string $version, ?string $reason = null): PolicyAdminAction
    {
        try {
            $row = new PolicyAdminAction(['action' => $action, 'profile_id' => $profile, 'version' => $version, 'reason' => $reason, 'result' => 'pending']);
            $row->forceFill(['user_id' => $request->user()->id])->save();

            return $row;
        } catch (Throwable $e) {
            Log::error('policy_admin.audit_unavailable', ['exception' => $e::class]);
            abort(503, 'The local admin audit could not be written, so nothing was sent to the Scope Enforcer.');
        }
    }

    private function finish(PolicyAdminAction $row, AdminActionResult $result, mixed $sha = null, mixed $profile = null, mixed $version = null): void
    {
        try {
            $row->forceFill([
                'result' => $result->state,
                'http_status' => $result->http,
                'code' => $result->code,
                'sha256' => is_string($sha) && preg_match('/\A[0-9a-f]{64}\z/', $sha) === 1 ? $sha : null,
                'profile_id' => $row->profile_id ?? (is_string($profile) && strlen($profile) <= 64 ? $profile : null),
                'version' => $row->version ?? (is_string($version) && strlen($version) <= 32 ? $version : null),
            ])->save();
        } catch (Throwable $e) {
            Log::error('policy_admin.audit_finish_failed', ['exception' => $e::class]);
        }
    }

    /** @return array<string, mixed> display-only report of a validate or upload call */
    private function report(string $kind, AdminActionResult $result): array
    {
        $d = $result->data;
        $ceiling = [];
        foreach (array_slice(is_array($d['ceiling_violations'] ?? null) ? $d['ceiling_violations'] : [], 0, 50) as $v) {
            if (is_array($v)) {
                $ceiling[] = ['code' => $this->text($v['code'] ?? null, 48), 'path' => $this->text($v['path'] ?? null, 120), 'message' => $this->text($v['message'] ?? null, 200)];
            }
        }
        $cov = is_array($d['coverage'] ?? null) ? $d['coverage'] : [];

        return [
            'kind' => $kind,
            'ok' => $result->isOk() && ($kind === 'upload' || ($d['ok'] ?? false) === true),
            'state' => $result->state,
            'http' => $result->http,
            'code' => $result->code,
            'detail' => $result->detail,
            'reason' => $this->text($d['reason'] ?? null, 40),
            'errors' => $this->strings($d['errors'] ?? null),
            'ceiling' => $ceiling,
            'sha256' => is_string($d['sha256'] ?? null) && preg_match('/\A[0-9a-f]{64}\z/', $d['sha256']) === 1 ? $d['sha256'] : null,
            'coverage' => ['verified_percent' => is_numeric($cov['verified_percent'] ?? null) ? (float) $cov['verified_percent'] : null,
                'verified_decision_percent' => is_numeric($cov['verified_decision_percent'] ?? null) ? (float) $cov['verified_decision_percent'] : null],
            'diff' => $this->diff($d['diff_vs_active'] ?? null),
        ];
    }

    /**
     * The difference from the active version, as the Scope Enforcer computed it: per rule a path, the kind of change and
     * the old and new setting as short text. Display only; this application never interprets it.
     *
     * @return array{total: int|null, truncated: bool, changes: list<array{path: string|null, change: string|null, old: string|null, new: string|null}>}|null
     */
    private function diff(mixed $diff): ?array
    {
        if (! is_array($diff) || ! is_array($diff['changes'] ?? null)) {
            return null;
        }
        $short = fn ($v) => $v === null ? null : mb_substr((string) json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 0, 240);
        $changes = [];
        foreach (array_slice(array_values($diff['changes']), 0, 50) as $c) {
            if (is_array($c)) {
                $changes[] = ['path' => $this->text($c['path'] ?? null, 160), 'change' => $this->text($c['change'] ?? null, 24), 'old' => $short($c['old'] ?? null), 'new' => $short($c['new'] ?? null)];
            }
        }

        return ['total' => is_int($diff['total_changes'] ?? null) ? $diff['total_changes'] : null, 'truncated' => ($diff['truncated'] ?? false) === true, 'changes' => $changes];
    }

    private function failure(string $prefix, AdminActionResult $result): string
    {
        return $prefix.': '.($result->detail !== '' ? $result->detail : $result->state).($result->code ? ' ('.$result->code.')' : '').'. Nothing was changed.';
    }

    /** @return array{message: string, tone: string, status: string} */
    private function flash(string $tone, string $message, string $status): array
    {
        return ['message' => $message, 'tone' => $tone, 'status' => $status];
    }

    /** @return list<string> */
    private function strings(mixed $value): array
    {
        return array_slice(array_values(array_filter(array_map(fn ($x) => is_string($x) ? $this->text($x, 240) : null, is_array($value) ? $value : []))), 0, 50);
    }

    private function text(mixed $value, int $max): ?string
    {
        return is_string($value) && $value !== '' ? mb_substr((string) preg_replace('/[\x00-\x1F\x7F]/u', ' ', $value), 0, $max) : null;
    }
}
