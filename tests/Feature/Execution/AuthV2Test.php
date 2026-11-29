<?php

use App\Services\Execution\CanonicalString;
use App\Services\Execution\ExecutionGate;
use App\Services\Execution\GateRefusal;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ScopeEnforcerClient;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;

/*
| Authorization format v2 (auth_version 2): the signature also binds profile_id and policy_sha256.
| Expected values come from VM 2's REAL signing module (docs/signing/signing_v2.py, run by
| docs/signing/generate_vectors_v2.py), not from the PHP port. v1 must keep working unchanged.
| Secrets are the DUMMY/WRONG test values only.
*/

function av2Request(array $in): ValidationRequest
{
    return new ValidationRequest($in['request_id'], $in['tool'], $in['action'], $in['target'], $in['parameters']);
}

function av2Result(array $in, array $token): ValidationResult
{
    return ValidationResult::fromBackend(
        $in['request_id'], Decision::Allow, 'LOW', true, [],
        ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
        $in['policy_version'],
        new Authorization($token['issued_at'], $token['expires_at'], $token['algorithm'], $token['signature'], $token['auth_version'] ?? null),
        null, null, $in['profile_id'] ?? null, $in['policy_sha256'] ?? null,
    );
}

afterEach(function () {
    Carbon::setTestNow();
    removeSigningSecret($this->secretDir ?? null);
});

// ------------------------------------------------------------ canonical string

it('builds the v2 canonical string exactly like VM 2 for every vector', function (array $vector) {
    $in = $vector['input'];

    expect(CanonicalString::buildV2($in['request_id'], $in['tool'], $in['action'], $in['target'], $in['parameters'], $in['policy_version'],
        $in['profile_id'], $in['policy_sha256'], $vector['issued_at'], $vector['expires_at']))->toBe($vector['canonical'])
        ->and(hash_hmac('sha256', $vector['canonical'], signingVectorsV2()['secret_dummy']))->toBe($vector['signature']);
})->with(array_column(signingVectorsV2()['vectors'], null, 'name') === [] ? [] : array_map(fn ($v) => [$v], array_column(signingVectorsV2()['vectors'], null, 'name')));

it('binds the profile and the policy hash: changing either changes the signed string', function () {
    $v = signingVectorsV2()['vectors'][0];
    $in = $v['input'];
    $base = fn (string $profile, string $sha) => CanonicalString::buildV2($in['request_id'], $in['tool'], $in['action'], $in['target'], $in['parameters'],
        $in['policy_version'], $profile, $sha, $v['issued_at'], $v['expires_at']);

    expect($base($in['profile_id'], $in['policy_sha256']))->toBe($v['canonical'])
        ->and($base('standard-1', $in['policy_sha256']))->not->toBe($v['canonical'])
        ->and($base($in['profile_id'], str_repeat('0', 64)))->not->toBe($v['canonical'])
        ->and($v['canonical'])->toStartWith('2:v2|');
});

// ------------------------------------------------------------------- the gate

it('matches every v2 verify case when run through the gate', function (array $case) {
    $data = signingVectorsV2();
    $this->secretDir = useSigningSecret($case['secret_used'] === 'wrong' ? $data['secret_wrong'] : $data['secret_dummy']);
    Carbon::setTestNow(Carbon::createFromTimestamp($case['now']));
    Cache::flush();

    $command = av2Request($case['input']);
    $result = av2Result($case['input'], $case['token']);
    $decision = app(ExecutionGate::class)->authorize($command, $result, $command);

    expect($decision->isAuthorized())->toBe($case['expected'], $case['name'].' => '.($decision->refusal?->value ?? 'authorized'));
})->with(array_map(fn ($c) => [$c], array_column(signingVectorsV2()['verify_cases'], null, 'name')));

it('refuses an authorization format it cannot verify before looking at the signature', function (mixed $version) {
    $data = signingVectorsV2();
    $this->secretDir = useSigningSecret($data['secret_dummy']);
    $v = $data['vectors'][0];
    Carbon::setTestNow(Carbon::createFromTimestamp($data['now']));
    $token = ['issued_at' => $v['issued_at'], 'expires_at' => $v['expires_at'], 'algorithm' => 'HMAC-SHA256', 'signature' => $v['signature'], 'auth_version' => $version];

    $decision = app(ExecutionGate::class)->authorize(av2Request($v['input']), av2Result($v['input'], $token), av2Request($v['input']));

    expect($decision->refusal)->toBe(GateRefusal::UnsupportedAuthVersion)->and($decision->refusal->message())->toContain('auth_version');
})->with([0, 3, 99, -1]);

it('still accepts v1 exactly as before and never falls back from v2 to v1', function () {
    $data = signingVectors();
    $this->secretDir = useSigningSecret($data['secret_dummy']);
    $v1 = $data['vectors'][0];
    Carbon::setTestNow(Carbon::createFromTimestamp($data['now']));
    $token = ['issued_at' => $v1['issued_at'], 'expires_at' => $v1['expires_at'], 'algorithm' => 'HMAC-SHA256', 'signature' => $v1['signature']];

    $v1Command = av2Request($v1['input']);
    expect(app(ExecutionGate::class)->authorize($v1Command, av2Result($v1['input'], $token), $v1Command)->isAuthorized())->toBeTrue();

    // the same v1 signature presented as v2 is rejected (no silent fallback)
    Cache::flush();
    $asV2 = av2Result($v1['input'] + ['profile_id' => 'standard-2', 'policy_sha256' => str_repeat('a', 64)], $token + ['auth_version' => 2]);
    $decision = app(ExecutionGate::class)->authorize($v1Command, $asV2, $v1Command);
    expect($decision->isAuthorized())->toBeFalse()->and($decision->refusal)->toBe(GateRefusal::SignatureInvalid);
});

it('keeps the v1 JSON shape unchanged and only adds auth_version for v2', function () {
    $v1 = new Authorization(1, 61, 'HMAC-SHA256', str_repeat('a', 64));
    $v2 = new Authorization(1, 61, 'HMAC-SHA256', str_repeat('a', 64), 2);

    expect(array_keys($v1->toArray()))->toBe(['issued_at', 'expires_at', 'algorithm', 'signature'])
        ->and(array_keys($v2->toArray()))->toBe(['issued_at', 'expires_at', 'algorithm', 'signature', 'auth_version']);
});

// --------------------------------------------------------------------- client

function av2Client(array $answer): ValidationResult
{
    $token = tempnam(sys_get_temp_dir(), 'shellseek-av2-token-');
    file_put_contents($token, 'fake-av2-token-0123456789abcdef');
    chmod($token, 0600);
    config(['scope_enforcer.base_url' => 'http://enforcer.test', 'scope_enforcer.token_file' => $token]);
    Http::fake(['enforcer.test/*' => fn (Request $r) => Http::response($answer)]);
    Sleep::fake();

    try {
        return app(ScopeEnforcerClient::class)->validate(new ValidationRequest('REQ-av2-1', 'nmap', 'service_detection', '10.99.99.1', ['-sV', '-p', '80']));
    } finally {
        @unlink($token);
    }
}

function av2Answer(array $auth = [], array $extra = []): array
{
    return array_replace([
        'request_id' => 'REQ-av2-1', 'decision' => 'ALLOW', 'risk_level' => 'LOW', 'execution_allowed' => true, 'reasons' => [],
        'validation' => ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
        'policy_version' => '2.1.0', 'profile_id' => 'standard-2', 'policy_sha256' => str_repeat('a', 64),
        'authorization' => array_replace(['issued_at' => 1_800_000_000, 'expires_at' => 1_800_000_060, 'algorithm' => 'HMAC-SHA256', 'signature' => str_repeat('ab', 32), 'auth_version' => 2], $auth),
    ], $extra);
}

it('reads auth_version 2 and keeps it with the profile and hash', function () {
    $r = av2Client(av2Answer());

    expect($r->isAllowCandidate())->toBeTrue()->and($r->authorization->authVersion)->toBe(2)
        ->and($r->profileId)->toBe('standard-2')->and($r->policySha256)->toBe(str_repeat('a', 64));
});

it('reads a v1 token without auth_version as before', function () {
    $answer = av2Answer();
    unset($answer['authorization']['auth_version']);
    $r = av2Client($answer);

    expect($r->isAllowCandidate())->toBeTrue()->and($r->authorization->authVersion)->toBeNull();
});

it('fails closed on a v2 ALLOW without a usable profile id or hash', function (array $extra) {
    $r = av2Client(av2Answer([], $extra));

    expect($r->isFailClosed())->toBeTrue()->and($r->decision)->toBe(Decision::Deny)->and($r->isAllowCandidate())->toBeFalse();
})->with([
    'no profile' => [['profile_id' => null]],
    'no hash' => [['policy_sha256' => null]],
    'malformed hash' => [['policy_sha256' => 'nope']],
    'malformed profile' => [['profile_id' => 'Standard 2']],
]);

it('fails closed when auth_version is not an integer', function (mixed $version) {
    expect(av2Client(av2Answer(['auth_version' => $version]))->isFailClosed())->toBeTrue();
})->with(['string 2' => ['2'], 'string 2.0' => ['2.0'], 'boolean' => [true], 'array' => [[2]], 'text' => ['v2']]);

it('passes an unknown integer version on so that the gate refuses it by name', function () {
    $r = av2Client(av2Answer(['auth_version' => 3]));

    expect($r->isFailClosed())->toBeFalse()->and($r->authorization->authVersion)->toBe(3);
});
