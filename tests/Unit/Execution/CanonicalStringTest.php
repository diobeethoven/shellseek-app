<?php

use App\Services\Execution\CanonicalString;

/*
| The canonical string and HMAC must match the backend's signing.py byte for
| byte. Expected values come from docs/signing/vectors.json, generated from
| the real backend code with a DUMMY secret.
*/

function csVectors(): array
{
    $data = json_decode(file_get_contents(dirname(__DIR__, 3).'/docs/signing/vectors.json'), true, 512, JSON_THROW_ON_ERROR);

    return array_combine(array_column($data['vectors'], 'name'), array_map(fn ($v) => [$v, $data], $data['vectors']));
}

it('reproduces the backend canonical string and signature', function (array $v, array $data) {
    $in = $v['input'];
    $canonical = CanonicalString::build(
        $in['request_id'], $in['tool'], $in['action'], $in['target'], $in['parameters'],
        $in['policy_version'], $v['issued_at'], $v['expires_at'],
    );

    expect($canonical)->toBe($v['canonical'])
        ->and(hash_hmac('sha256', $canonical, $data['secret_dummy']))->toBe($v['signature'])
        ->and(hash_hmac('sha256', $canonical, $data['secret_wrong']))->not->toBe($v['signature']);
})->with(csVectors());

it('covers the tricky encodings in the vectors', function () {
    expect(array_keys(csVectors()))->toContain(
        'param_with_slash', 'param_non_ascii_bmp', 'param_astral_surrogate_pair', 'param_del_char_0x7f',
        'param_order_swapped', 'request_id_max_64_chars', 'whois_domain_no_params',
    );
});

it('encodes parameters like Python json.dumps(ensure_ascii=True, separators=(",", ":"))', function () {
    expect(CanonicalString::jsonList([]))->toBe('[]')
        ->and(CanonicalString::jsonList(['a"b', 'c\\d', "\n\r\t\x08\x0c", "\x01\x1f", '/x']))
        ->toBe('["a\\"b","c\\\\d","\\n\\r\\t\\b\\f","\\u0001\\u001f","/x"]');
});

it('counts code points, not bytes, in the length prefix', function () {
    $s = CanonicalString::build('R', 't', 'a', 'é', [], '1.0', 1, 2);

    expect($s)->toContain('|1:é|');
});

it('rejects invalid UTF-8 instead of guessing', function () {
    expect(fn () => CanonicalString::build('R', 't', 'a', "\xff", [], '1.0', 1, 2))->toThrow(InvalidArgumentException::class)
        ->and(fn () => CanonicalString::jsonList(["\xc3"]))->toThrow(InvalidArgumentException::class);
});
