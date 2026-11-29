<?php

use App\Services\Execution\CanonicalString;
use App\Services\Execution\ExecutionGate;
use App\Services\Execution\GateRefusal;
use App\Services\Execution\HmacSignatureVerifier;
use App\Services\Execution\SignatureCheck;
use App\Services\ScopeEnforcer\ApprovalGrant;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;

/*
| Approval authorizations (auth_version 3, kind "approval"). Expected values come from VM 2's REAL signing module
| (docs/signing/signing_v3.py, run by docs/signing/generate_vectors_v3.py), not from the PHP port. ALLOW (v1/v2) must
| keep working, a v3 token must never pass as an ALLOW and an ALLOW token never as an approval. DUMMY secrets only.
*/

const AV3_VALIDATION = ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true];

function av3Gate(): ExecutionGate
{
    return new ExecutionGate(app(HmacSignatureVerifier::class), app('config'), app(HmacSignatureVerifier::class));
}

function av3Warning(string $requestId, string $policyVersion): ValidationResult
{
    return ValidationResult::fromBackend($requestId, Decision::Warning, 'MEDIUM', false, ['needs review'], AV3_VALIDATION, $policyVersion, null, null, null, null, null, true);
}

function av3Grant(array $vector, array $over = []): ApprovalGrant
{
    $in = $vector['input'];

    return new ApprovalGrant(
        new Authorization($vector['issued_at'], $vector['expires_at'], 'HMAC-SHA256', $vector['signature'], 3, 'approval', $vector['approval_of'], $vector['approved_by']),
        $vector['approval_of'], $vector['approved_by'], $in['policy_version'], $over['profile_id'] ?? $in['profile_id'], $over['policy_sha256'] ?? $in['policy_sha256'], false,
    );
}

function av3Request(array $in, array $over = []): ValidationRequest
{
    $in = $over + $in;

    return new ValidationRequest($in['request_id'], $in['tool'], $in['action'], $in['target'], $in['parameters']);
}

beforeEach(function () {
    $this->secretDir = useSigningSecret(signingVectorsV3()['secret_dummy']);
    Cache::flush();
});

afterEach(function () {
    Carbon::setTestNow();
    removeSigningSecret($this->secretDir ?? null);
});

it('builds the v3 canonical string exactly like VM 2 for every vector', function (array $vector) {
    $in = $vector['input'];

    expect(CanonicalString::buildV3($vector['kind'], $vector['approval_of'], $vector['approved_by'], $in['tool'], $in['action'], $in['target'], $in['parameters'],
        $in['policy_version'], $in['profile_id'], $in['policy_sha256'], $vector['issued_at'], $vector['expires_at']))->toBe($vector['canonical'])
        ->and(hash_hmac('sha256', $vector['canonical'], signingVectorsV3()['secret_dummy']))->toBe($vector['signature']);
})->with(array_map(fn ($v) => [$v], array_column(signingVectorsV3()['vectors'], null, 'name')));

it('gives the same answer as VM 2 for every verify case, through the real gate', function () {
    $v3 = signingVectorsV3();
    $base = collect($v3['vectors'])->firstWhere('name', $v3['verify_cases'][0]['vector']);

    foreach ($v3['verify_cases'] as $case) {
        Cache::flush();
        $secretDir = $case['secret_used'] === 'wrong' ? useSigningSecret($v3['secret_wrong']) : null;
        Carbon::setTestNow(Carbon::createFromTimestamp($case['now']));
        config(['scope_enforcer.requested_by' => $case['approved_by']]);

        $tok = $case['token'];
        $in = $case['input'];
        // the case's approval_of is the request the approval is checked against
        $requestId = $case['approval_of'];
        $grant = new ApprovalGrant(
            new Authorization($tok['issued_at'], $tok['expires_at'], $tok['algorithm'], $tok['signature'], $tok['auth_version'] ?? null, $tok['kind'] ?? null, $tok['approval_of'] ?? null, $tok['approved_by'] ?? null),
            $tok['approval_of'] ?? '', $tok['approved_by'] ?? '', $in['policy_version'], $in['profile_id'] ?? '', $in['policy_sha256'] ?? '', false,
        );
        $request = av3Request($in, ['request_id' => $requestId]);
        $decision = av3Gate()->authorizeApproved($request, av3Warning($requestId, $in['policy_version']), $grant, $request);

        expect($decision->isAuthorized())->toBe($case['expected'], $case['name'].' => '.($decision->refusal?->value ?? 'authorized'));
        if ($secretDir !== null) {
            removeSigningSecret($secretDir);
            $this->secretDir = useSigningSecret($v3['secret_dummy']);
        }
    }
    expect($base)->not->toBeNull();
});

it('accepts the valid vector once and refuses the replay', function () {
    $v = signingVectorsV3()['vectors'][0];
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectorsV3()['now']));
    $request = av3Request($v['input']);
    $warning = av3Warning($request->requestId, $v['input']['policy_version']);

    expect(av3Gate()->authorizeApproved($request, $warning, av3Grant($v), $request)->isAuthorized())->toBeTrue()
        ->and(av3Gate()->authorizeApproved($request, $warning, av3Grant($v), $request)->refusal)->toBe(GateRefusal::Replayed);
});

it('refuses a changed command, request, profile or policy hash', function (string $what) {
    $v = signingVectorsV3()['vectors'][0];
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectorsV3()['now']));
    $in = $v['input'];
    $request = av3Request($in);
    $warning = av3Warning($request->requestId, $in['policy_version']);

    $decision = match ($what) {
        'tool' => av3Gate()->authorizeApproved($request, $warning, av3Grant($v), av3Request($in, ['tool' => 'whois'])),
        'target' => av3Gate()->authorizeApproved($request, $warning, av3Grant($v), av3Request($in, ['target' => '10.99.99.1'])),
        'parameters' => av3Gate()->authorizeApproved($request, $warning, av3Grant($v), av3Request($in, ['parameters' => ['-sV']])),
        'request' => av3Gate()->authorizeApproved(av3Request($in, ['request_id' => 'REQ-777']), av3Warning('REQ-777', $in['policy_version']), av3Grant($v), av3Request($in, ['request_id' => 'REQ-777'])),
        'profile' => av3Gate()->authorizeApproved($request, $warning, av3Grant($v, ['profile_id' => 'standard-1']), $request),
        'hash' => av3Gate()->authorizeApproved($request, $warning, av3Grant($v, ['policy_sha256' => str_repeat('0', 64)]), $request),
    };

    expect($decision->isAuthorized())->toBeFalse()
        ->and($decision->refusal)->toBeIn([GateRefusal::CommandMismatch, GateRefusal::RequestIdMismatch, GateRefusal::ApprovalMismatch, GateRefusal::SignatureInvalid]);
})->with(['tool', 'target', 'parameters', 'request', 'profile', 'hash']);

it('never accepts an approval as an ALLOW, nor an ALLOW as an approval', function () {
    $v = signingVectorsV3()['vectors'][0];
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectorsV3()['now']));
    $in = $v['input'];
    $request = av3Request($in);

    // an approval authorization put into an ALLOW decision: refused by name, before the signature
    $asAllow = ValidationResult::fromBackend($request->requestId, Decision::Allow, 'LOW', true, [], AV3_VALIDATION, $in['policy_version'],
        new Authorization($v['issued_at'], $v['expires_at'], 'HMAC-SHA256', $v['signature'], 3, 'approval', $v['approval_of'], $v['approved_by']),
        null, null, $in['profile_id'], $in['policy_sha256']);
    expect(av3Gate()->authorize($request, $asAllow, $request)->refusal)->toBe(GateRefusal::UnsupportedAuthVersion);

    // an ALLOW result (even a perfectly valid one) is not a WARNING, so authorizeApproved refuses it
    expect(av3Gate()->authorizeApproved($request, $asAllow, av3Grant($v), $request)->refusal)->toBe(GateRefusal::NotApprovedWarning);

    // the plain verifier of ALLOW authorizations says Invalid for v3
    expect(app(HmacSignatureVerifier::class)->verify($request, $asAllow))->toBe(SignatureCheck::Invalid);
});

it('refuses without a grant, for a non-backend or non-WARNING decision, and when no approval verifier is wired', function () {
    $v = signingVectorsV3()['vectors'][0];
    Carbon::setTestNow(Carbon::createFromTimestamp(signingVectorsV3()['now']));
    $request = av3Request($v['input']);
    $warning = av3Warning($request->requestId, $v['input']['policy_version']);

    expect(av3Gate()->authorizeApproved($request, $warning, null, $request)->refusal)->toBe(GateRefusal::MissingApproval)
        ->and(av3Gate()->authorizeApproved($request, ValidationResult::failClosed($request->requestId, App\Services\ScopeEnforcer\FailureCode::Timeout), av3Grant($v), $request)->refusal)->toBe(GateRefusal::NotBackendDecision)
        ->and((new ExecutionGate(app(HmacSignatureVerifier::class), app('config')))->authorizeApproved($request, $warning, av3Grant($v), $request)->refusal)->toBe(GateRefusal::SignatureUnavailable);
});

it('reports the signature as unavailable when the signing secret cannot be read', function () {
    $v = signingVectorsV3()['vectors'][0];
    removeSigningSecret($this->secretDir);
    config(['scope_enforcer.signing_secret_file' => sys_get_temp_dir().'/shellseek-missing-'.bin2hex(random_bytes(4))]);

    expect(app(HmacSignatureVerifier::class)->verifyApproval(av3Request($v['input']), av3Grant($v)))->toBe(SignatureCheck::Unavailable);
});
