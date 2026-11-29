<?php

namespace App\Services\Execution;

use InvalidArgumentException;

/**
 * Canonical string signed by the Scope Enforcer, reproduced byte for byte
 * from the backend's app/core/signing.py (copy in docs/signing/signing.py):
 *
 *   parts = [v1, request_id, tool, action, target, params_json,
 *            policy_version, str(issued_at), str(expires_at)]
 *   "|".join(f"{len(p)}:{p}" for p in parts)
 *
 * - len() in Python counts Unicode code points, hence mb_strlen(UTF-8).
 * - params_json = json.dumps(list, ensure_ascii=True, separators=(",", ":")).
 *   PHP's json_encode differs (it keeps DEL 0x7f raw and escapes "/"), so
 *   the list is encoded here by hand with Python's exact rules.
 *
 * Proven against docs/signing/vectors.json (tests/Unit/Execution/CanonicalStringTest.php).
 * Invalid UTF-8 throws: the caller treats that as an invalid signature.
 */
final class CanonicalString
{
    public const VERSION = 'v1';

    public const VERSION_V2 = 'v2';

    public const VERSION_V3 = 'v3';

    public const KIND_APPROVAL = 'approval';

    /** Python json ESCAPE_DCT short escapes. */
    private const SHORT_ESCAPES = [
        0x22 => '\\"',
        0x5C => '\\\\',
        0x08 => '\\b',
        0x0C => '\\f',
        0x0A => '\\n',
        0x0D => '\\r',
        0x09 => '\\t',
    ];

    /**
     * @param  list<string>  $parameters
     */
    public static function build(
        string $requestId,
        string $tool,
        string $action,
        string $target,
        array $parameters,
        string $policyVersion,
        int $issuedAt,
        int $expiresAt,
    ): string {
        $parts = [
            self::VERSION,
            $requestId,
            $tool,
            $action,
            $target,
            self::jsonList($parameters),
            $policyVersion,
            (string) $issuedAt,
            (string) $expiresAt,
        ];

        return implode('|', array_map(self::field(...), $parts));
    }

    /**
     * v2 (auth_version 2): the v1 fields plus profile_id and policy_sha256 after policy_version, prefix "v2", from
     * canonical_string_v2() in docs/signing/signing_v2.py. Proven against docs/signing/vectors_v2.json.
     *
     * @param  list<string>  $parameters
     */
    public static function buildV2(
        string $requestId,
        string $tool,
        string $action,
        string $target,
        array $parameters,
        string $policyVersion,
        string $profileId,
        string $policySha256,
        int $issuedAt,
        int $expiresAt,
    ): string {
        $parts = [
            self::VERSION_V2,
            $requestId,
            $tool,
            $action,
            $target,
            self::jsonList($parameters),
            $policyVersion,
            $profileId,
            $policySha256,
            (string) $issuedAt,
            (string) $expiresAt,
        ];

        return implode('|', array_map(self::field(...), $parts));
    }

    /**
     * v3 (auth_version 3, human approval of a WARNING): kind, approval_of (the WARNING request_id) and approved_by are
     * signed with the command, profile and policy hash. From canonical_string_v3() in docs/signing/signing_v3.py,
     * proven against docs/signing/vectors_v3.json.
     *
     * @param  list<string>  $parameters
     */
    public static function buildV3(
        string $kind,
        string $approvalOf,
        string $approvedBy,
        string $tool,
        string $action,
        string $target,
        array $parameters,
        string $policyVersion,
        string $profileId,
        string $policySha256,
        int $issuedAt,
        int $expiresAt,
    ): string {
        $parts = [
            self::VERSION_V3,
            $kind,
            $approvalOf,
            $approvedBy,
            $tool,
            $action,
            $target,
            self::jsonList($parameters),
            $policyVersion,
            $profileId,
            $policySha256,
            (string) $issuedAt,
            (string) $expiresAt,
        ];

        return implode('|', array_map(self::field(...), $parts));
    }

    /**
     * json.dumps(list(parameters), ensure_ascii=True, separators=(",", ":"))
     *
     * @param  list<string>  $parameters
     */
    public static function jsonList(array $parameters): string
    {
        $items = [];
        foreach ($parameters as $parameter) {
            if (! is_string($parameter)) {
                throw new InvalidArgumentException('Parameters must be strings.');
            }
            $items[] = self::jsonString($parameter);
        }

        return '['.implode(',', $items).']';
    }

    private static function field(string $value): string
    {
        self::assertUtf8($value);

        return mb_strlen($value, 'UTF-8').':'.$value;
    }

    private static function jsonString(string $value): string
    {
        self::assertUtf8($value);

        $out = '"';
        foreach (mb_str_split($value, 1, 'UTF-8') as $char) {
            $cp = mb_ord($char, 'UTF-8');

            if (isset(self::SHORT_ESCAPES[$cp])) {
                $out .= self::SHORT_ESCAPES[$cp];
            } elseif ($cp >= 0x20 && $cp <= 0x7E) {
                $out .= $char;
            } elseif ($cp < 0x10000) {
                $out .= sprintf('\\u%04x', $cp);
            } else {
                // astral code point -> UTF-16 surrogate pair, as Python does
                $v = $cp - 0x10000;
                $out .= sprintf('\\u%04x\\u%04x', 0xD800 | ($v >> 10), 0xDC00 | ($v & 0x3FF));
            }
        }

        return $out.'"';
    }

    private static function assertUtf8(string $value): void
    {
        if (! mb_check_encoding($value, 'UTF-8')) {
            throw new InvalidArgumentException('Canonical fields must be valid UTF-8.');
        }
    }
}
