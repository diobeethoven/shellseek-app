<?php

use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

/*
| The Scope Enforcer now reports profile_id and policy_sha256. The client reads them
| leniently: a well-formed value is kept, anything else becomes null. They never change
| a decision and never make a valid ALLOW fail.
*/

const PM_HASH = '2a003c36acd9aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

function pmAnswer(array $extra = [], string $decision = 'ALLOW'): array
{
    return array_replace([
        'request_id' => 'REQ-pm-1', 'decision' => $decision, 'risk_level' => 'LOW', 'execution_allowed' => $decision === 'ALLOW',
        'reasons' => [], 'validation' => ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
        'policy_version' => '2.1.0',
        'authorization' => $decision === 'ALLOW' ? ['issued_at' => 1_700_000_000, 'expires_at' => 1_700_000_060, 'algorithm' => 'HMAC-SHA256', 'signature' => str_repeat('ab', 32)] : null,
    ], $extra);
}

beforeEach(function () {
    Sleep::fake();
    $this->token = tempnam(sys_get_temp_dir(), 'shellseek-pm-token-');
    file_put_contents($this->token, 'fake-pm-token-0123456789abcdef');
    chmod($this->token, 0600);
    config(['scope_enforcer.base_url' => 'http://enforcer.test', 'scope_enforcer.token_file' => $this->token]);
});

afterEach(fn () => @unlink($this->token));

function pmValidate(array $answer): App\Services\ScopeEnforcer\ValidationResult
{
    Http::fake(['enforcer.test/*' => fn (Request $r) => Http::response($answer)]);

    return app(ScopeEnforcerClient::class)->validate(new ValidationRequest('REQ-pm-1', 'nmap', 'service_detection', '10.99.99.1', ['-sV', '-p', '80']));
}

it('keeps a well-formed profile id and policy hash', function () {
    $r = pmValidate(pmAnswer(['profile_id' => 'standard-2', 'policy_sha256' => PM_HASH]));

    expect($r->origin)->toBe('backend')->and($r->decision)->toBe(Decision::Allow)->and($r->isAllowCandidate())->toBeTrue()
        ->and($r->profileId)->toBe('standard-2')->and($r->policySha256)->toBe(PM_HASH)
        ->and($r->toArray())->toMatchArray(['profile_id' => 'standard-2', 'policy_sha256' => PM_HASH]);
});

it('stores null for a missing field and never fails the decision because of it', function () {
    $r = pmValidate(pmAnswer());

    expect($r->decision)->toBe(Decision::Allow)->and($r->isAllowCandidate())->toBeTrue()
        ->and($r->profileId)->toBeNull()->and($r->policySha256)->toBeNull();
});

it('drops a malformed profile id or hash instead of correcting it', function (mixed $profile, mixed $hash) {
    $r = pmValidate(pmAnswer(['profile_id' => $profile, 'policy_sha256' => $hash]));

    expect($r->decision)->toBe(Decision::Allow)->and($r->isAllowCandidate())->toBeTrue()
        ->and($r->profileId)->toBeNull()->and($r->policySha256)->toBeNull();
})->with([
    'upper case' => ['Standard-2', strtoupper(PM_HASH)],
    'markup' => ['<script>alert(1)</script>', 'not-a-hash'],
    'too long' => [str_repeat('a', 65), PM_HASH.'00'],
    'leading dash' => ['-standard', substr(PM_HASH, 1)],
    'spaces' => ['standard 2', ' '.substr(PM_HASH, 1)],
    'wrong types' => [['standard-2'], 12345],
    'null' => [null, null],
]);

it('reads the fields on WARNING and DENY too', function (string $decision) {
    $r = pmValidate(pmAnswer(['profile_id' => 'standard-1', 'policy_sha256' => PM_HASH], $decision));

    expect($r->decision->value)->toBe($decision)->and($r->profileId)->toBe('standard-1')->and($r->authorization)->toBeNull();
})->with(['WARNING', 'DENY']);

it('does not treat the new fields as part of the authorization', function () {
    $r = pmValidate(pmAnswer(['profile_id' => 'standard-2', 'policy_sha256' => PM_HASH]));

    expect(array_keys($r->authorization->toArray()))->toBe(['issued_at', 'expires_at', 'algorithm', 'signature']);
});
