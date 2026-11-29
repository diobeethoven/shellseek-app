<?php

namespace App\Services\ScopeEnforcer;

use App\Support\SecretFileReader;
use App\Support\SecretUnavailableException;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use JsonException;
use Throwable;

/**
 * Asks the Scope Enforcer (VM 2) to approve a WARNING a human chose to continue (POST /api/v1/approve, contract in
 * docs/approval-api.md of VM 2). Like ScopeEnforcerClient this is NOT a policy engine: it sends the command exactly as
 * stored and returns what VM 2 answered. Laravel never approves anything itself.
 *
 * - Own token file (SCOPE_ENFORCER_APPROVAL_TOKEN_FILE); the validation and admin tokens are never used here.
 * - Fixed approver label = config scope_enforcer.requested_by: VM 2 compares it with the requester of the WARNING, and
 *   no account name or id ever leaves this machine.
 * - NO retry: VM 2 consumes an approval once, so a second attempt could only give a confusing 409.
 * - Fail-closed: anything other than a well-formed 200 that matches the request is Unavailable. Never throws.
 */
final class ScopeEnforcerApprovalClient
{
    public const APPROVE_PATH = '/api/v1/approve';

    private const REFUSALS_BY_ERROR = [
        'invalid_request' => ApprovalRefusal::InvalidRequest,
        'not_found' => ApprovalRefusal::NotFound,
        'already_approved' => ApprovalRefusal::AlreadyApproved,
        'expired' => ApprovalRefusal::Expired,
        'approver_mismatch' => ApprovalRefusal::ApproverMismatch,
        'now_denied' => ApprovalRefusal::NowDenied,
        'command_mismatch' => ApprovalRefusal::CommandMismatch,
        'not_warning' => ApprovalRefusal::NotWarning,
        'not_approvable' => ApprovalRefusal::NotApprovable,
        'reasons_changed' => ApprovalRefusal::ReasonsChanged,
    ];

    public function __construct(
        private readonly SecretFileReader $secrets,
        private readonly Config $config,
    ) {}

    /**
     * @param  list<string>  $acknowledgedReasonCodes the reason codes the user was shown on the WARNING
     */
    public function approve(ValidationRequest $command, array $acknowledgedReasonCodes): ApprovalResult
    {
        try {
            try {
                $token = $this->secrets->read((string) $this->config->get('scope_enforcer.approval_token_file'));
            } catch (SecretUnavailableException $e) {
                return $this->unavailable($command->requestId, 'token: '.$e->getMessage());
            }

            $approvedBy = (string) $this->config->get('scope_enforcer.requested_by');
            $body = json_encode([
                'request_id' => $command->requestId,
                'command' => [
                    'tool' => $command->tool, 'action' => $command->action,
                    'target' => $command->target, 'parameters' => $command->parameters,
                ],
                'approved_by' => $approvedBy,
                'acknowledged_reason_codes' => array_values($acknowledgedReasonCodes),
            ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

            if (strlen($body) > (int) $this->config->get('scope_enforcer.max_request_bytes')) {
                return $this->unavailable($command->requestId, 'request too large');
            }

            try {
                $response = Http::acceptJson()
                    ->withoutRedirecting()
                    ->connectTimeout((float) $this->config->get('scope_enforcer.connect_timeout'))
                    ->timeout((float) $this->config->get('scope_enforcer.timeout'))
                    ->withToken($token->reveal())
                    ->withBody($body, 'application/json')
                    ->post(rtrim((string) $this->config->get('scope_enforcer.base_url'), '/').self::APPROVE_PATH);
            } catch (ConnectionException) {
                return $this->unavailable($command->requestId, 'connection');
            }

            return $this->interpret($command, $approvedBy, $response);
        } catch (JsonException) {
            return $this->unavailable($command->requestId, 'encoding');
        } catch (Throwable $e) {
            return $this->unavailable($command->requestId, $e::class);
        }
    }

    private function interpret(ValidationRequest $command, string $approvedBy, Response $response): ApprovalResult
    {
        $id = $command->requestId;
        $data = json_decode($response->body(), true, 32);
        $data = is_array($data) && ! array_is_list($data) ? $data : null;

        if ($response->status() !== 200) {
            if ($data === null) {
                return $this->unavailable($id, 'HTTP '.$response->status());
            }
            $error = is_string($data['error'] ?? null) ? $data['error'] : '';
            $refusal = self::REFUSALS_BY_ERROR[$error] ?? null;
            // 401, 5xx and anything unknown are "no trustworthy answer", never a decision
            if ($refusal === null) {
                return $this->unavailable($id, 'HTTP '.$response->status().' '.mb_substr($error, 0, 40));
            }

            return ApprovalResult::refused(
                $refusal,
                $refusal === ApprovalRefusal::ReasonsChanged
                    ? ScopeEnforcerClient::displayEntries($data['reason_details'] ?? null, ['code', 'severity', 'field', 'message'])
                    : null,
            );
        }

        $grant = $data === null ? null : $this->grantFrom($id, $approvedBy, $data);

        return $grant === null ? $this->unavailable($id, 'malformed 200') : ApprovalResult::granted($grant);
    }

    /** Strict shape check; the signature itself is verified later by the ExecutionGate. */
    private function grantFrom(string $id, string $approvedBy, array $data): ?ApprovalGrant
    {
        $a = $data['authorization'] ?? null;
        if (($data['approved'] ?? null) !== true || ($data['kind'] ?? null) !== 'approval'
            || ($data['request_id'] ?? null) !== $id || ($data['approval_of'] ?? null) !== $id
            || ($data['approved_by'] ?? null) !== $approvedBy
            || ! is_array($a)
            || ! is_int($a['issued_at'] ?? null) || ! is_int($a['expires_at'] ?? null)
            || ($a['algorithm'] ?? null) !== ScopeEnforcerClient::AUTH_ALGORITHM
            || ! is_string($a['signature'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $a['signature']) !== 1
            || ($a['auth_version'] ?? null) !== 3 || ($a['kind'] ?? null) !== 'approval'
            || ($a['approval_of'] ?? null) !== $id || ($a['approved_by'] ?? null) !== $approvedBy
            || $a['expires_at'] <= $a['issued_at']) {
            return null;
        }
        $profileId = $data['profile_id'] ?? null;
        $sha = $data['policy_sha256'] ?? null;
        if (! is_string($profileId) || preg_match('/\A[a-z0-9][a-z0-9_.\-]{0,63}\z/', $profileId) !== 1
            || ! is_string($sha) || preg_match('/\A[0-9a-f]{64}\z/', $sha) !== 1
            || ! is_string($data['policy_version'] ?? null) || $data['policy_version'] === '') {
            return null;
        }

        return new ApprovalGrant(
            new Authorization($a['issued_at'], $a['expires_at'], $a['algorithm'], $a['signature'], 3, 'approval', $id, $approvedBy),
            $id, $approvedBy, $data['policy_version'], $profileId, $sha, ($data['policy_changed'] ?? false) === true,
        );
    }

    private function unavailable(string $requestId, string $detail): ApprovalResult
    {
        // Never log tokens, headers or bodies.
        Log::warning('scope_enforcer.approval_unavailable', ['request_id' => $requestId, 'detail' => $detail]);

        return ApprovalResult::refused(ApprovalRefusal::Unavailable);
    }
}
