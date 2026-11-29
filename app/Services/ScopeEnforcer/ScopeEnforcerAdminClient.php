<?php

namespace App\Services\ScopeEnforcer;

use App\Support\SecretFileReader;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Facades\Http;
use Throwable;

/**
 * READ-ONLY client of the Scope Enforcer admin API (GET /admin/v1/active, GET /admin/v1/policies).
 *
 * Separate from ScopeEnforcerClient on purpose: it uses its own admin token file, never the
 * validation token, and it can only read. There is no write method here; uploading, activating,
 * archiving and deleting versions are not built yet. Everything it returns is for display:
 * validation, the gate and execution never use it, and an unreachable or odd answer simply
 * becomes a labelled state (never an exception, never a 500).
 *
 * Shapes are checked strictly and anything unexpected is dropped or turns the call into INVALID.
 */
final class ScopeEnforcerAdminClient
{
    private const PROFILE = '/\A[a-z0-9][a-z0-9_.\-]{0,63}\z/';

    private const VERSION = '/\A[0-9A-Za-z][0-9A-Za-z._+\-]{0,31}\z/';

    private const SHA256 = '/\A[0-9a-f]{64}\z/';

    private const STATE = '/\A[a-z][a-z_\-]{0,23}\z/';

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

    /** @return array<string, mixed>|AdminReadResult the decoded JSON object, or the failure state */
    private function get(string $path): array|AdminReadResult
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
        $json = $response->status() === 200 ? $response->json() : null;
        if (! is_array($json) || ($json !== [] && array_is_list($json))) {
            return AdminReadResult::failed($response->status() === 200 ? AdminReadResult::INVALID : AdminReadResult::UNREACHABLE);
        }

        return $json;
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
}
