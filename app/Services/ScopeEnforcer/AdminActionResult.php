<?php

namespace App\Services\ScopeEnforcer;

/**
 * Outcome of a WRITE (or dry-run) call to the Scope Enforcer admin API. `state` is one of the constants below,
 * `code` is the backend's machine code (e.g. active_changed, version_exists), `detail` its one-line text. Both are
 * sanitised; the views escape them. A transport problem is never an exception, only a state.
 */
final class AdminActionResult
{
    public const OK = 'ok';

    public const REJECTED = 'rejected';

    public const CONFLICT = 'conflict';

    public const NOT_FOUND = 'not_found';

    public const TOO_LARGE = 'too_large';

    public const UNAUTHORIZED = 'unauthorized';

    public const FORBIDDEN = 'forbidden';

    public const NOT_CONFIGURED = 'not_configured';

    public const UNREACHABLE = 'unreachable';

    public const INVALID = 'invalid';

    public const ERROR = 'error';

    private const MESSAGES = [
        self::NOT_CONFIGURED => 'The admin token file is missing or not mode 600, so nothing was sent to the Scope Enforcer.',
        self::UNREACHABLE => 'The Scope Enforcer could not be reached. Nothing was changed.',
        self::INVALID => 'The Scope Enforcer answered with an unexpected format.',
        self::UNAUTHORIZED => 'The Scope Enforcer refused the admin token.',
        self::FORBIDDEN => 'The Scope Enforcer refused this source address.',
        self::TOO_LARGE => 'The file is larger than the Scope Enforcer accepts.',
        self::ERROR => 'The Scope Enforcer reported an internal error.',
    ];

    /** @param array<string, mixed> $data */
    private function __construct(
        public readonly string $state,
        public readonly ?int $http,
        public readonly ?string $code,
        public readonly string $detail,
        public readonly array $data,
    ) {}

    /** @param array<string, mixed> $data */
    public static function ok(int $http, array $data): self
    {
        return new self(self::OK, $http, null, '', $data);
    }

    /** @param array<string, mixed> $data */
    public static function fromHttp(int $http, ?string $code, string $detail, array $data): self
    {
        $state = match (true) {
            $http === 401 => self::UNAUTHORIZED,
            $http === 403 => self::FORBIDDEN,
            $http === 404 => self::NOT_FOUND,
            $http === 409 => self::CONFLICT,
            $http === 413 => self::TOO_LARGE,
            in_array($http, [400, 422], true) => self::REJECTED,
            default => self::ERROR,
        };

        return new self($state, $http, $code, $detail !== '' ? $detail : (self::MESSAGES[$state] ?? ''), $data);
    }

    public static function failed(string $state): self
    {
        return new self($state, null, null, self::MESSAGES[$state] ?? self::MESSAGES[self::INVALID], []);
    }

    public function isOk(): bool
    {
        return $this->state === self::OK;
    }
}
