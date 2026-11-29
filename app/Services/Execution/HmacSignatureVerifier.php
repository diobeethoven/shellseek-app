<?php

namespace App\Services\Execution;

use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use App\Support\Secret;
use App\Support\SecretFileReader;
use Illuminate\Contracts\Config\Repository as Config;
use Throwable;

/**
 * Verifies the backend's HMAC-SHA256 authorization over the command that is
 * about to run (port of verify_authorization() in docs/signing/signing.py).
 *
 * - Unavailable: the signing secret file is missing/unreadable/insecure.
 * - Invalid:     anything else that is not an exact match (wrong algorithm,
 *                malformed or uppercase signature, any field changed, ...).
 * - Valid:       hash_equals(expected lowercase hex, received signature).
 *
 * Lifetime (expiry, TTL, clock skew) and the request_id/command binding are
 * checked by ExecutionGate before this class is called. Never throws.
 * The secret is read per call and never stored, logged or returned.
 */
final class HmacSignatureVerifier implements SignatureVerifier
{
    public function __construct(
        private readonly SecretFileReader $reader,
        private readonly Config $config,
    ) {}

    public function verify(ValidationRequest $command, ValidationResult $result): SignatureCheck
    {
        try {
            $secret = $this->secret();
        } catch (Throwable) {
            return SignatureCheck::Unavailable;
        }

        try {
            $auth = $result->authorization;
            if ($auth === null || $result->policyVersion === null
                || $auth->algorithm !== ScopeEnforcerClient::AUTH_ALGORITHM
                || preg_match('/^[0-9a-f]{64}$/D', $auth->signature) !== 1) {
                return SignatureCheck::Invalid;
            }

            // null/1 = v1 (as before). 2 also binds the profile and the policy file hash taken from the
            // stored decision; without them, or for any other version, the signature is invalid (never a fallback).
            if ($auth->authVersion === null || $auth->authVersion === 1) {
                $message = CanonicalString::build(
                    $command->requestId,
                    $command->tool,
                    $command->action,
                    $command->target,
                    $command->parameters,
                    $result->policyVersion,
                    $auth->issuedAt,
                    $auth->expiresAt,
                );
            } elseif ($auth->authVersion === 2 && $result->profileId !== null && $result->policySha256 !== null) {
                $message = CanonicalString::buildV2(
                    $command->requestId,
                    $command->tool,
                    $command->action,
                    $command->target,
                    $command->parameters,
                    $result->policyVersion,
                    $result->profileId,
                    $result->policySha256,
                    $auth->issuedAt,
                    $auth->expiresAt,
                );
            } else {
                return SignatureCheck::Invalid;
            }

            $expected = hash_hmac('sha256', $message, $secret->reveal());

            return hash_equals($expected, $auth->signature) ? SignatureCheck::Valid : SignatureCheck::Invalid;
        } catch (Throwable) {
            return SignatureCheck::Invalid;
        }
    }

    /**
     * True when the signing secret file can be read (System Status only;
     * it never decides whether a command may run).
     */
    public function isReady(): bool
    {
        try {
            $this->secret();

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    private function secret(): Secret
    {
        return $this->reader->read((string) $this->config->get('scope_enforcer.signing_secret_file'));
    }
}
