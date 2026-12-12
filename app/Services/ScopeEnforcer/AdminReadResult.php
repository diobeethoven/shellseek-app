<?php

namespace App\Services\ScopeEnforcer;

/**
 * Outcome of a READ-ONLY call to the Scope Enforcer admin API. It is for display only: nothing in
 * the validation or execution path ever consults it. `state` is one of the constants below and
 * `message` is a fixed text (never a server message, a path or a token).
 */
final class AdminReadResult
{
    public const OK = 'ok';

    public const NOT_CONFIGURED = 'not_configured';

    public const UNAUTHORIZED = 'unauthorized';

    public const UNREACHABLE = 'unreachable';

    public const INVALID = 'invalid';

    public const NOT_FOUND = 'not_found';

    /** VM 2 answered, but with an error status: not the same thing as being unreachable. */
    public const REFUSED = 'refused';

    private const MESSAGES = [
        self::NOT_CONFIGURED => 'The admin token file is missing or not mode 600, so the official profile cannot be read.',
        self::UNAUTHORIZED => 'The Scope Enforcer refused the admin token.',
        self::UNREACHABLE => 'The Scope Enforcer could not be reached.',
        self::INVALID => 'The Scope Enforcer answered with an unexpected format.',
        self::NOT_FOUND => 'The Scope Enforcer has no such version (it may never have been stored, or it was deleted).',
    ];

    private function __construct(
        public readonly string $state,
        public readonly ?array $data,
        public readonly string $message,
    ) {}

    public static function ok(array $data): self
    {
        return new self(self::OK, $data, '');
    }

    public static function failed(string $state): self
    {
        return new self($state, null, self::MESSAGES[$state] ?? self::MESSAGES[self::INVALID]);
    }

    /** Only the status number and VM 2's short error code are shown, never its message text. */
    public static function refused(int $status, ?string $code): self
    {
        $code = $code !== null && preg_match('/\A[a-z_]{1,40}\z/', $code) === 1 ? ', error: '.$code : '';

        return new self(self::REFUSED, null, 'The Scope Enforcer answered with an error (HTTP '.$status.$code.').');
    }

    public function isOk(): bool
    {
        return $this->state === self::OK;
    }
}
