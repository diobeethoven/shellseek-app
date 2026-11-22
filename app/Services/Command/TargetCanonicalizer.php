<?php

namespace App\Services\Command;

/**
 * Mirrors the backend's target normalization (command_parser._classify_target)
 * so that the target SENT to the Scope Enforcer, the target in the signed
 * canonical string and the target EXECUTED are one and the same string.
 *
 *  (a) contains "/" -> CIDR: IPv4 address + prefix 0-32 (leading zeros
 *      allowed, e.g. "024") or a contiguous dotted netmask; host bits must
 *      be zero. Result "address/prefix" with an integer prefix.
 *  (b) valid IPv4 (no leading zeros, as Python's ipaddress) -> unchanged.
 *  (c) anything else -> strtolower() (API input is ASCII-only by contract).
 *
 * This class does NOT fix, trim or guess, and it makes NO scope decision:
 * it never rejects, allows or compares against allowed targets. Anything it
 * does not recognise (malformed CIDR, IPv6, odd formats) is returned AS-IS
 * and the Scope Enforcer decides (normally DENY). If this ever differs from
 * the backend, the only effect is a signature mismatch => refusal, never a
 * wrong permission.
 *
 * Verified against docs/signing/target_vectors.json.
 */
final class TargetCanonicalizer
{
    private const OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])';

    public function canonicalize(string $target): string
    {
        if (str_contains($target, '/')) {
            return self::cidr($target) ?? $target;
        }

        if (self::isIpv4($target)) {
            return $target;
        }

        return strtolower($target);
    }

    /** Canonical "address/prefix", or null when not an exact strict IPv4 network. */
    private static function cidr(string $target): ?string
    {
        $parts = explode('/', $target);
        if (count($parts) !== 2 || ! self::isIpv4($parts[0])) {
            return null;
        }
        [$address, $mask] = $parts;

        $prefix = self::prefix($mask);
        if ($prefix === null) {
            return null;
        }

        $netmask = $prefix === 0 ? 0 : (0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF;
        if ((self::toInt($address) & ~$netmask & 0xFFFFFFFF) !== 0) {
            return null; // host bits set: backend uses strict=True
        }

        return $address.'/'.$prefix;
    }

    private static function prefix(string $mask): ?int
    {
        if (preg_match('/^[0-9]+$/D', $mask) === 1) {
            $digits = ltrim($mask, '0');
            if ($digits === '') {
                return 0;
            }

            return strlen($digits) <= 2 && (int) $digits <= 32 ? (int) $digits : null;
        }

        if (! self::isIpv4($mask)) {
            return null;
        }

        // contiguous netmask only: ones followed by zeros
        $inverted = ~self::toInt($mask) & 0xFFFFFFFF;
        if (($inverted & ($inverted + 1)) !== 0) {
            return null;
        }

        return 32 - substr_count(decbin($inverted), '1');
    }

    private static function isIpv4(string $value): bool
    {
        return preg_match('/^'.self::OCTET.'(?:\.'.self::OCTET.'){3}$/D', $value) === 1;
    }

    private static function toInt(string $ipv4): int
    {
        $n = 0;
        foreach (explode('.', $ipv4) as $octet) {
            $n = ($n << 8) | (int) $octet;
        }

        return $n;
    }
}
