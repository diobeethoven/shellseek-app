<?php

use App\Services\Command\TargetCanonicalizer;
use App\Services\Execution\CanonicalString;
use App\Services\Execution\ExecutionGate;
use App\Services\ScopeEnforcer\Authorization;
use App\Services\ScopeEnforcer\Decision;
use App\Services\ScopeEnforcer\ValidationRequest;
use App\Services\ScopeEnforcer\ValidationResult;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;

/*
| Vectors for the `local` target sentinel (docs/signing/local_target_vectors.json, from VM 2, candidate/active policy 2.1.0).
| DUMMY secret only. For every case that carries an authorization (ALLOW), the PHP canonical string and the HMAC for v1 AND v2 must equal
| the file exactly, and the real ExecutionGate must authorize it with each format. Cases without authorization (DENY) are checked only
| for what Laravel itself does with the target (TargetCanonicalizer); the decision belongs to VM 2.
*/

function localTargetVectors(): array
{
    return json_decode(file_get_contents(dirname(__DIR__, 3).'/docs/signing/local_target_vectors.json'), true, 512, JSON_THROW_ON_ERROR);
}

function localAllowCases(): array
{
    return array_map(fn ($c) => [$c], array_column(array_filter(localTargetVectors()['cases'], fn ($c) => ($c['authorization'] ?? null) !== null), null, 'label'));
}

function localVectorResult(array $in, array $token): ValidationResult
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

it('builds v1 and v2 canonical strings and signatures exactly like VM 2', function (array $case) {
    $r = $case['request'];
    $a = $case['authorization'];
    $secret = localTargetVectors()['dummy_signing_secret'];
    $version = localTargetVectors()['policy_version'];

    $v1 = CanonicalString::build($r['request_id'], $r['tool'], $r['action'], $r['target'], $r['parameters'], $version, $a['issued_at'], $a['expires_at']);
    $v2 = CanonicalString::buildV2($r['request_id'], $r['tool'], $r['action'], $r['target'], $r['parameters'], $version,
        $a['v2']['profile_id'], $a['v2']['policy_sha256'], $a['issued_at'], $a['expires_at']);

    expect($v1)->toBe($a['v1']['canonical'])
        ->and(hash_hmac('sha256', $v1, $secret))->toBe($a['v1']['signature'])
        ->and($v2)->toBe($a['v2']['canonical'])
        ->and(hash_hmac('sha256', $v2, $secret))->toBe($a['v2']['signature']);
})->with(localAllowCases());

it('lets the real gate authorize every ALLOW case with a v1 and with a v2 signature', function (array $case) {
    $r = $case['request'];
    $a = $case['authorization'];
    $this->secretDir = useSigningSecret(localTargetVectors()['dummy_signing_secret']);
    Carbon::setTestNow(Carbon::createFromTimestamp($a['issued_at'] + 5));

    $command = new ValidationRequest($r['request_id'], $r['tool'], $r['action'], $r['target'], $r['parameters']);
    foreach (['v1' => null, 'v2' => 2] as $format => $authVersion) {
        Cache::flush();
        $sig = $a[$format];
        $token = ['issued_at' => $a['issued_at'], 'expires_at' => $a['expires_at'], 'algorithm' => 'HMAC-SHA256', 'signature' => $sig['signature'], 'auth_version' => $authVersion];
        $input = $r + ['policy_version' => localTargetVectors()['policy_version']] + ($format === 'v2' ? ['profile_id' => $sig['profile_id'], 'policy_sha256' => $sig['policy_sha256']] : []);
        $decision = app(ExecutionGate::class)->authorize($command, localVectorResult($input, $token), $command);

        expect($decision->isAuthorized())->toBeTrue($case['label'].' '.$format.' => '.($decision->refusal?->value ?? 'authorized'));
    }
})->with(localAllowCases());

it('keeps the sentinel and every look-alike target byte-for-byte except the case rule it shares with VM 2', function () {
    $canon = app(TargetCanonicalizer::class);

    // The sentinel itself and the look-alikes that VM 2 DENYs must reach VM 2 unchanged, so the backend decides.
    foreach (['local', 'localhost', 'local.', '10.99.99.1', '192.0.2.1'] as $target) {
        expect($canon->canonicalize($target))->toBe($target);
    }
});
