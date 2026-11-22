<?php

use App\Services\Execution\ExecutionGate;
use App\Services\Execution\HmacSignatureVerifier;
use App\Services\Execution\SignatureCheck;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Carbon;

/*
| The real HMAC verifier against the backend's verify_cases
| (docs/signing/vectors.json), run through the ExecutionGate exactly as in
| production. Secrets are the DUMMY/WRONG test values only.
*/

function hvRequest(array $in): ValidationRequest
{
    return new ValidationRequest($in['request_id'], $in['tool'], $in['action'], $in['target'], $in['parameters']);
}

function hvResult(string $requestId, array $token, string $policyVersion): ValidationResult
{
    return ValidationResult::fromBackend(
        $requestId, Decision::Allow, 'LOW', true, [],
        ['command_valid' => true, 'target_valid' => true, 'tool_valid' => true, 'parameters_valid' => true],
        $policyVersion,
        new Authorization($token['issued_at'], $token['expires_at'], $token['algorithm'], $token['signature']),
    );
}

function hvCases(): array
{
    $data = signingVectors();
    $cases = [];
    foreach ($data['verify_cases'] as $case) {
        $cases[$case['name']] = [$case];
    }

    return $cases;
}

afterEach(function () {
    Carbon::setTestNow();
    removeSigningSecret($this->secretDir ?? null);
});

it('matches every backend verify case when run through the gate', function (array $case) {
    $data = signingVectors();
    $this->secretDir = useSigningSecret($case['secret_used'] === 'wrong' ? $data['secret_wrong'] : $data['secret_dummy']);
    Carbon::setTestNow(Carbon::createFromTimestamp($case['now']));

    // The backend signed nmap_basic; the case input is what Laravel would run.
    $signed = signingVectors()['vectors'][array_search($case['vector'], array_column($data['vectors'], 'name'), true)]['input'];
    $command = hvRequest($case['input']);
    $result = hvResult($command->requestId, $case['token'], $case['input']['policy_version']);

    // policy_version comes from the response; tampering it means the response says something else
    $decision = app(ExecutionGate::class)->authorize($command, $result, $command);

    expect($decision->isAuthorized())->toBe($case['expected'], $case['name'].' => '.($decision->refusal?->value ?? 'authorized'));
    if ($case['expected']) {
        expect($command->target)->toBe($signed['target']);
    }
})->with(hvCases());

it('reports Unavailable without a readable signing secret', function () {
    $data = signingVectors();
    $v = $data['vectors'][0];
    $verifier = app(HmacSignatureVerifier::class);

    expect($verifier->isReady())->toBeFalse()
        ->and($verifier->verify(hvRequest($v['input']), hvResult('REQ-001', $v, '1.0')))->toBe(SignatureCheck::Unavailable);
});

it('reports Unavailable for a signing secret file with insecure permissions', function () {
    $data = signingVectors();
    $v = $data['vectors'][0];
    $this->secretDir = useSigningSecret($data['secret_dummy']);
    chmod($this->secretDir.'/secret', 0644);

    expect(app(HmacSignatureVerifier::class)->verify(hvRequest($v['input']), hvResult('REQ-001', $v, '1.0')))
        ->toBe(SignatureCheck::Unavailable);
});

it('accepts the exact signature and refuses malformed ones without throwing', function () {
    $data = signingVectors();
    $v = $data['vectors'][0];
    $this->secretDir = useSigningSecret($data['secret_dummy']);
    $verifier = app(HmacSignatureVerifier::class);
    $req = hvRequest($v['input']);
    $token = fn (array $o) => array_replace($v, $o);

    expect($verifier->isReady())->toBeTrue()
        ->and($verifier->verify($req, hvResult('REQ-001', $v, '1.0')))->toBe(SignatureCheck::Valid);

    foreach ([
        ['signature' => strtoupper($v['signature'])],
        ['signature' => substr($v['signature'], 0, 62)],
        ['signature' => $v['signature'].'00'],
        ['signature' => ''],
        ['signature' => "\xff\xfe"],
        ['algorithm' => 'HMAC-SHA512'],
        ['issued_at' => $v['issued_at'] + 1],
    ] as $override) {
        expect($verifier->verify($req, hvResult('REQ-001', $token($override), '1.0')))->toBe(SignatureCheck::Invalid);
    }

    // a parameter that is not valid UTF-8 cannot be canonicalized -> Invalid, never an exception
    $bad = new ValidationRequest('REQ-001', 'nmap', 'service_detection', '192.168.100.50', ['-sV', "\xc3"]);
    expect($verifier->verify($bad, hvResult('REQ-001', $v, '1.0')))->toBe(SignatureCheck::Invalid);
});

it('never exposes the secret through the verifier', function () {
    $data = signingVectors();
    $this->secretDir = useSigningSecret($data['secret_dummy']);
    $verifier = app(HmacSignatureVerifier::class);

    expect(print_r($verifier, true))->not->toContain($data['secret_dummy'])
        ->and(json_encode((array) $verifier))->not->toContain($data['secret_dummy']);
});
