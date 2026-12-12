<?php

namespace App\Services\ScopeEnforcer;

use App\Support\SecretFileReader;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Facades\Http;
use Throwable;

/**
 * Client of the Scope Enforcer admin API (/admin/v1).
 *
 * Separate from ScopeEnforcerClient on purpose: it uses its own admin token file, never the validation token, and
 * identifies itself with the fixed actor label `laravel-admin` (no user name or id is ever sent; the local admin who
 * acted is recorded only in the local policy_admin_actions table). Reads (active, policies, version, audit, guidance)
 * are display only. Writes (validate, upload, activate, archive, trash, evaluate) are only reachable through the
 * `admin` middleware; the Scope Enforcer re-checks everything (schema, ceiling, hash) and stays the only decision
 * maker. Nothing here is used by validation, the gate or execution. Every failure becomes a labelled state: never an
 * exception, never a 500.
 *
 * Response shapes are checked strictly and anything unexpected is dropped or turns the call into INVALID.
 */
final class ScopeEnforcerAdminClient
{
    private const PROFILE = '/\A[a-z0-9][a-z0-9_.\-]{0,63}\z/';

    private const VERSION = '/\A[0-9A-Za-z][0-9A-Za-z._+\-]{0,31}\z/';

    private const SHA256 = '/\A[0-9a-f]{64}\z/';

    private const STATE = '/\A[a-z][a-z_\-]{0,23}\z/';

    /** The label sent to VM 2 for every admin call (its audit trail); never a user name or id. */
    public const ACTOR = 'laravel-admin';

    /** Upload limit of the Scope Enforcer (2 MB); checked here too so nothing larger is sent. */
    public const MAX_UPLOAD_BYTES = 2_097_152;

    public function __construct(
        private readonly SecretFileReader $reader,
        private readonly Config $config,
    ) {}

    /** The official active pointer and what the running service reports it loaded. */
    public function active(): AdminReadResult
    {
        $body = $this->get('/admin/v1/active');
        if ($body instanceof AdminReadResult) {
            return $body;
        }

        $pointer = $this->identity($body['pointer'] ?? null);
        $runtime = $this->identity($body['runtime'] ?? null);
        $runtimeState = $body['runtime']['state'] ?? null;
        if ($pointer === null || $runtime === null || ! is_string($runtimeState) || preg_match(self::STATE, $runtimeState) !== 1) {
            return AdminReadResult::failed(AdminReadResult::INVALID);
        }

        return AdminReadResult::ok([
            'pointer' => $pointer + [
                'activated_by' => $this->text($body['pointer']['activated_by'] ?? null, 64),
                'activated_at' => $this->text($body['pointer']['activated_at'] ?? null, 40),
                'reason' => $this->text($body['pointer']['reason'] ?? null, 200),
            ],
            'runtime' => $runtime + ['state' => $runtimeState],
        ]);
    }

    /**
     * Every stored version of every profile.
     *
     * @return AdminReadResult data: ['versions' => list<array>]
     */
    public function policies(): AdminReadResult
    {
        $body = $this->get('/admin/v1/policies');
        if ($body instanceof AdminReadResult) {
            return $body;
        }

        $raw = $body['versions'] ?? null;
        if (! is_array($raw) || ! array_is_list($raw)) {
            return AdminReadResult::failed(AdminReadResult::INVALID);
        }

        $versions = [];
        foreach ($raw as $row) {
            $identity = $this->identity($row);
            $state = is_array($row) ? ($row['state'] ?? null) : null;
            if ($identity === null || ! is_string($state) || preg_match(self::STATE, $state) !== 1) {
                return AdminReadResult::failed(AdminReadResult::INVALID);
            }
            $versions[] = $identity + [
                'state' => $state,
                'ever_active' => ($row['ever_active'] ?? null) === true,
                'size' => is_int($row['size'] ?? null) && $row['size'] >= 0 ? $row['size'] : null,
                'created_at' => $this->text($row['created_at'] ?? null, 40),
                'created_by' => $this->text($row['created_by'] ?? null, 64),
            ];
        }

        return AdminReadResult::ok(['versions' => $versions]);
    }

    /** One stored version: identity, coverage, ceiling flag and a short summary of the document (never the whole file). */
    public function version(string $profile, string $version): AdminReadResult
    {
        $body = $this->get('/admin/v1/policies/'.rawurlencode($profile).'/'.rawurlencode($version));
        if ($body instanceof AdminReadResult) {
            return $body;
        }

        $identity = $this->identity($body);
        $state = $body['state'] ?? null;
        $doc = $body['document'] ?? null;
        if ($identity === null || ! is_string($state) || preg_match(self::STATE, $state) !== 1 || ! is_array($doc)) {
            return AdminReadResult::failed(AdminReadResult::INVALID);
        }

        $tools = [];
        foreach (is_array($doc['tools'] ?? null) ? $doc['tools'] : [] as $name => $tool) {
            if (is_string($name) && is_array($tool) && strlen($name) <= 40) {
                $tools[] = [
                    'name' => $name,
                    'kind' => $this->text($tool['kind'] ?? null, 24),
                    'flags' => is_array($tool['flags'] ?? null) ? count($tool['flags']) : 0,
                ];
            }
        }
        $targets = [];
        foreach (is_array($doc['engagement']['allowed_targets'] ?? null) ? $doc['engagement']['allowed_targets'] : [] as $t) {
            if (is_array($t)) {
                $targets[] = $this->text($t['type'] ?? null, 16).' '.$this->text($t['value'] ?? null, 64);
            }
        }
        // tools that have at least one runtime action: the tools this version can actually decide on (ALLOW/WARNING/DENY rules)
        $runtimeTools = [];
        foreach (is_array($doc['runtime']['actions'] ?? null) ? array_keys($doc['runtime']['actions']) : [] as $name) {
            if (is_string($name) && preg_match('/\A[a-z0-9_-]{1,32}\z/', $name) === 1) {
                $runtimeTools[] = $name;
            }
        }
        sort($runtimeTools);
        $coverage = is_array($body['coverage'] ?? null) ? $body['coverage'] : [];
        $meta = is_array($doc['meta'] ?? null) ? $doc['meta'] : [];

        return AdminReadResult::ok($identity + [
            'state' => $state,
            'ever_active' => ($body['ever_active'] ?? null) === true,
            'size' => is_int($body['size'] ?? null) ? $body['size'] : null,
            'created_at' => $this->text($body['created_at'] ?? null, 40),
            'created_by' => $this->text($body['created_by'] ?? null, 64),
            'ceiling_ok' => ($body['ceiling_ok'] ?? null) === true,
            'description' => $this->text($meta['description'] ?? null, 400),
            'policy_version' => $this->text($meta['policy_version'] ?? null, 32),
            'allowed_targets' => array_slice($targets, 0, 20),
            'tools' => $tools,
            'runtime_tools' => array_slice($runtimeTools, 0, 200),
            'explicit_deny_tools' => array_slice(array_values(array_filter(
                is_array($doc['explicit_deny_tools'] ?? null) ? $doc['explicit_deny_tools'] : [],
                fn ($x) => is_string($x) && strlen($x) <= 40,
            )), 0, 60),
            'coverage' => [
                'rules_total' => is_int($coverage['rules_total'] ?? null) ? $coverage['rules_total'] : null,
                'rules_with_verified_source' => is_int($coverage['rules_with_verified_source'] ?? null) ? $coverage['rules_with_verified_source'] : null,
                'verified_percent' => is_numeric($coverage['verified_percent'] ?? null) ? (float) $coverage['verified_percent'] : null,
                'verified_decision_percent' => is_numeric($coverage['verified_decision_percent'] ?? null) ? (float) $coverage['verified_decision_percent'] : null,
                'sources_by_type' => $this->counts($coverage['sources_by_type'] ?? null),
            ],
        ]);
    }

    /**
     * The whole policy document of one stored version, decoded as objects (so `{}` and `[]` stay different), for the
     * form editor and the comparison. Display and construction only; never used for a decision.
     */
    public function document(string $profile, string $version): AdminReadResult
    {
        $raw = $this->getRaw('/admin/v1/policies/'.rawurlencode($profile).'/'.rawurlencode($version));
        if ($raw instanceof AdminReadResult) {
            return $raw;
        }

        $decoded = json_decode($raw, false, 64);
        if (! $decoded instanceof \stdClass || ! ($decoded->document ?? null) instanceof \stdClass || ! ($decoded->document->tools ?? null) instanceof \stdClass) {
            return AdminReadResult::failed(AdminReadResult::INVALID);
        }

        return AdminReadResult::ok(['document' => $decoded->document, 'sha256' => is_string($decoded->sha256 ?? null) ? $decoded->sha256 : null]);
    }

    /** Audit trail of the Scope Enforcer, newest first. */
    public function audit(int $limit = 25, ?int $before = null): AdminReadResult
    {
        $query = '?limit='.max(1, min(100, $limit)).($before !== null ? '&before='.$before : '');
        $body = $this->get('/admin/v1/audit'.$query);
        if ($body instanceof AdminReadResult) {
            return $body;
        }
        if (! is_array($body['entries'] ?? null) || ! array_is_list($body['entries'])) {
            return AdminReadResult::failed(AdminReadResult::INVALID);
        }

        $entries = [];
        foreach (array_slice($body['entries'], 0, 100) as $e) {
            if (! is_array($e) || ! is_int($e['seq'] ?? null)) {
                return AdminReadResult::failed(AdminReadResult::INVALID);
            }
            $entries[] = [
                'seq' => $e['seq'],
                'ts' => $this->text($e['ts'] ?? null, 40),
                'action' => $this->text($e['action'] ?? null, 32),
                'actor' => $this->text($e['actor'] ?? null, 64),
                'result' => $this->text($e['result'] ?? null, 16),
                'profile_id' => $this->text($e['profile_id'] ?? null, 64),
                'version' => $this->text($e['version'] ?? null, 32),
                'sha256' => is_string($e['sha256'] ?? null) && preg_match(self::SHA256, $e['sha256']) === 1 ? $e['sha256'] : null,
                'code' => $this->text($e['code'] ?? null, 64),
                'reason' => $this->text($e['reason'] ?? null, 200),
            ];
        }

        return AdminReadResult::ok(['entries' => $entries, 'next_before' => is_int($body['next_before'] ?? null) ? $body['next_before'] : null]);
    }

    /** The static guidance text of the Scope Enforcer (shown as is, escaped; this application never rewrites it). */
    public function guidance(): AdminReadResult
    {
        $body = $this->get('/admin/v1/guidance');

        return $body instanceof AdminReadResult ? $body : AdminReadResult::ok($body);
    }

    // ---- writes (behind the `admin` middleware) -------------------------------------------------------

    /** Check a policy file without storing it. The body is forwarded as is. */
    public function validateFile(string $raw): AdminActionResult
    {
        return $this->send('POST', '/admin/v1/policies/validate', $raw);
    }

    /** Store a new INACTIVE version. The body is forwarded as is; the Scope Enforcer validates and enforces the ceiling. */
    public function upload(string $raw): AdminActionResult
    {
        return $this->send('POST', '/admin/v1/policies', $raw);
    }

    /** @param array{profile_id: string, version: string}|null $expectedActive what the admin saw as active */
    public function activate(string $profile, string $version, string $reason, ?array $expectedActive): AdminActionResult
    {
        return $this->send('POST', '/admin/v1/policies/'.rawurlencode($profile).'/'.rawurlencode($version).'/activate',
            json_encode(['reason' => $reason, 'expected_active' => $expectedActive], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }

    public function archive(string $profile, string $version): AdminActionResult
    {
        return $this->send('POST', '/admin/v1/policies/'.rawurlencode($profile).'/'.rawurlencode($version).'/archive', '{}');
    }

    public function trash(string $profile, string $version): AdminActionResult
    {
        return $this->send('POST', '/admin/v1/policies/'.rawurlencode($profile).'/'.rawurlencode($version).'/trash', '{}');
    }

    /**
     * Dry run of one command against a stored version: a decision only, no authorization, nothing executed.
     *
     * @param  list<string>  $parameters
     */
    public function evaluate(string $profile, string $version, string $tool, string $action, string $target, array $parameters): AdminActionResult
    {
        return $this->send('POST', '/admin/v1/evaluate', json_encode([
            'profile_id' => $profile, 'version' => $version,
            'command' => ['tool' => $tool, 'action' => $action, 'target' => $target, 'parameters' => array_values($parameters)],
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    }

    private function send(string $method, string $path, string $body): AdminActionResult
    {
        if (strlen($body) > self::MAX_UPLOAD_BYTES) {
            return AdminActionResult::failed(AdminActionResult::TOO_LARGE);
        }

        try {
            $token = $this->reader->read((string) $this->config->get('scope_enforcer.admin_token_file'));
        } catch (Throwable) {
            return AdminActionResult::failed(AdminActionResult::NOT_CONFIGURED);
        }

        try {
            $response = Http::withToken($token->reveal())
                ->withHeaders(['X-Admin-Actor' => self::ACTOR])
                ->acceptJson()
                ->withBody($body, 'application/json')
                ->connectTimeout((float) $this->config->get('scope_enforcer.admin_connect_timeout'))
                ->timeout((float) $this->config->get('scope_enforcer.admin_write_timeout'))
                ->send($method, rtrim((string) $this->config->get('scope_enforcer.base_url'), '/').$path);
        } catch (Throwable) {
            return AdminActionResult::failed(AdminActionResult::UNREACHABLE);
        }

        $json = $response->json();
        $data = is_array($json) && ($json === [] || ! array_is_list($json)) ? $json : null;

        if ($response->successful()) {
            return $data === null ? AdminActionResult::failed(AdminActionResult::INVALID) : AdminActionResult::ok($response->status(), $data);
        }

        $code = is_string($data['error'] ?? null) && preg_match('/\A[a-z_]{1,40}\z/', $data['error']) === 1 ? $data['error'] : null;

        return AdminActionResult::fromHttp($response->status(), $code, $this->text($data['detail'] ?? null, 300) ?? '', $data ?? []);
    }

    /** @return array<string, mixed>|AdminReadResult the decoded JSON object, or the failure state */
    private function get(string $path): array|AdminReadResult
    {
        $raw = $this->getRaw($path);
        if ($raw instanceof AdminReadResult) {
            return $raw;
        }

        $json = json_decode($raw, true);

        return is_array($json) && ($json === [] || ! array_is_list($json)) ? $json : AdminReadResult::failed(AdminReadResult::INVALID);
    }

    /** @return string|AdminReadResult the raw body of a 200 answer, or the failure state */
    private function getRaw(string $path): string|AdminReadResult
    {
        try {
            $token = $this->reader->read((string) $this->config->get('scope_enforcer.admin_token_file'));
        } catch (Throwable) {
            return AdminReadResult::failed(AdminReadResult::NOT_CONFIGURED);
        }

        try {
            $response = Http::withToken($token->reveal())
                ->acceptJson()
                ->connectTimeout((float) $this->config->get('scope_enforcer.admin_connect_timeout'))
                ->timeout((float) $this->config->get('scope_enforcer.admin_timeout'))
                ->get(rtrim((string) $this->config->get('scope_enforcer.base_url'), '/').$path);
        } catch (Throwable) {
            return AdminReadResult::failed(AdminReadResult::UNREACHABLE);
        }

        if (in_array($response->status(), [401, 403], true)) {
            return AdminReadResult::failed(AdminReadResult::UNAUTHORIZED);
        }
        if ($response->status() === 404) {
            return AdminReadResult::failed(AdminReadResult::NOT_FOUND);
        }
        if ($response->status() !== 200) {
            $code = $response->json('error');

            return AdminReadResult::refused($response->status(), is_string($code) ? $code : null);
        }

        return $response->body();
    }

    /** @return array{profile_id: string, version: string, sha256: string}|null */
    private function identity(mixed $row): ?array
    {
        if (! is_array($row)) {
            return null;
        }
        $profile = $row['profile_id'] ?? null;
        $version = $row['version'] ?? null;
        $sha = $row['sha256'] ?? null;
        if (! is_string($profile) || preg_match(self::PROFILE, $profile) !== 1
            || ! is_string($version) || preg_match(self::VERSION, $version) !== 1
            || ! is_string($sha) || preg_match(self::SHA256, $sha) !== 1) {
            return null;
        }

        return ['profile_id' => $profile, 'version' => $version, 'sha256' => $sha];
    }

    private function text(mixed $value, int $max): ?string
    {
        return is_string($value) && $value !== '' ? mb_substr((string) preg_replace('/[\x00-\x1F\x7F]/u', ' ', $value), 0, $max) : null;
    }

    /** @return array<string, int> string => int map (e.g. source type counts), anything else is dropped */
    private function counts(mixed $value): array
    {
        $out = [];
        foreach (is_array($value) ? $value : [] as $k => $v) {
            if (is_string($k) && strlen($k) <= 40 && is_int($v)) {
                $out[$k] = $v;
            }
        }

        return $out;
    }
}
