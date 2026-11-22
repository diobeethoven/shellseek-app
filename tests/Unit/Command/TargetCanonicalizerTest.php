<?php

use App\Services\Command\TargetCanonicalizer;

/*
| docs/signing/target_vectors.json was generated from the backend's real
| command_parser._classify_target. Valid entries must canonicalize to exactly
| the backend's "normalized" value; rejected entries are never "repaired".
*/

function tcVectors(bool $valid): array
{
    $data = json_decode(file_get_contents(dirname(__DIR__, 3).'/docs/signing/target_vectors.json'), true, 512, JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($data['results'] as $r) {
        if ($r['valid'] === $valid) {
            $out[$r['input']] = [$r];
        }
    }

    return $out;
}

it('produces exactly the backend normalized target for every valid vector', function (array $r) {
    expect((new TargetCanonicalizer)->canonicalize($r['input']))->toBe($r['normalized']);
})->with(tcVectors(true));

it('never repairs a target the backend rejects', function (array $r) {
    $input = $r['input'];
    $result = (new TargetCanonicalizer)->canonicalize($input);

    // CIDR-like or IP-like input stays byte for byte; anything else only loses upper case
    $expected = str_contains($input, '/') || preg_match('/^[0-9.:]+$/', $input) === 1 ? $input : strtolower($input);
    expect($result)->toBe($expected);
})->with(tcVectors(false));

it('has both valid and rejected vectors to check', function () {
    expect(count(tcVectors(true)))->toBeGreaterThanOrEqual(10)
        ->and(count(tcVectors(false)))->toBeGreaterThanOrEqual(20);
});

it('is idempotent', function (string $input) {
    $c = new TargetCanonicalizer;
    expect($c->canonicalize($c->canonicalize($input)))->toBe($c->canonicalize($input));
})->with(array_merge(
    array_keys(tcVectors(true)),
    array_keys(tcVectors(false)),
    ['10.0.0.0/255.0.0.0', '10.0.0.0/008', '0.0.0.0/0.0.0.0', 'A/B', ''],
));

it('handles masks and prefixes beyond the vectors like Python ipaddress (netmask only)', function (string $in, string $out) {
    expect((new TargetCanonicalizer)->canonicalize($in))->toBe($out);
})->with([
    'netmask /8' => ['10.0.0.0/255.0.0.0', '10.0.0.0/8'],
    'netmask /0' => ['0.0.0.0/0.0.0.0', '0.0.0.0/0'],
    'netmask /32' => ['192.168.100.50/255.255.255.255', '192.168.100.50/32'],
    'many leading zeros' => ['192.168.100.50/0000032', '192.168.100.50/32'],
    'zero prefix with zeros' => ['0.0.0.0/000', '0.0.0.0/0'],
    'non-contiguous mask kept' => ['192.168.100.0/255.0.255.0', '192.168.100.0/255.0.255.0'],
    'hostmask kept (backend would accept it -> signature mismatch -> refused)' => ['192.168.100.0/0.0.0.255', '192.168.100.0/0.0.0.255'],
    'signed prefix kept' => ['192.168.100.0/+24', '192.168.100.0/+24'],
    'mask with leading zero octet kept' => ['192.168.100.0/255.255.255.00', '192.168.100.0/255.255.255.00'],
    'address with leading zeros kept' => ['192.168.001.0/24', '192.168.001.0/24'],
    'upper case inside CIDR-like input kept' => ['ABC/24', 'ABC/24'],
    'huge prefix kept' => ['10.0.0.0/99999999999999999999', '10.0.0.0/99999999999999999999'],
]);

it('only lowercases ASCII and never trims', function () {
    $c = new TargetCanonicalizer;
    expect($c->canonicalize(' Example.COM '))->toBe(' example.com ')
        ->and($c->canonicalize('EXAMPLE.COM.'))->toBe('example.com.')
        ->and($c->canonicalize(''))->toBe('');
});
