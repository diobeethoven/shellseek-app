<?php

use App\Models\ActivityLog;
use App\Models\User;
use Tests\TestCase;

/*
|--------------------------------------------------------------------------
| Test Case binding
|--------------------------------------------------------------------------
| Feature tests boot the Laravel application. Unit tests stay framework-free
| unless a specific test file opts in.
*/

pest()->extend(TestCase::class)->in('Feature');

/**
 * Sign in as an active account (default) for tests of application pages,
 * which all sit behind ['auth', 'active']. Logs are only visible to their
 * owner, so test rows should be owned by this user (see ownedBy()).
 */
function signIn(?User $user = null): User
{
    $user ??= User::factory()->create();
    test()->actingAs($user);

    return $user;
}

/** Give a test row to the signed-in user (user_id is not mass-assignable). */
function ownedBy(ActivityLog $log, ?User $user = null): ActivityLog
{
    $log->forceFill(['user_id' => ($user ?? auth()->user())?->id])->save();

    return $log;
}

/** Backend signature test vectors (generated from the real signing.py with a DUMMY secret). */
function signingVectors(): array
{
    return json_decode(file_get_contents(dirname(__DIR__).'/docs/signing/vectors.json'), true, 512, JSON_THROW_ON_ERROR);
}

/** Test vectors of the v2 authorization format, generated from VM 2's real signing module (docs/signing/generate_vectors_v2.py). */
function signingVectorsV2(): array
{
    return json_decode(file_get_contents(dirname(__DIR__).'/docs/signing/vectors_v2.json'), true, 512, JSON_THROW_ON_ERROR);
}

/** Test vectors of the v3 (approval) authorization format, generated from VM 2's real signing module (docs/signing/generate_vectors_v3.py). */
function signingVectorsV3(): array
{
    return json_decode(file_get_contents(dirname(__DIR__).'/docs/signing/vectors_v3.json'), true, 512, JSON_THROW_ON_ERROR);
}

/**
 * Write a test-only signing secret to a fresh mode-600 file and point the
 * config at it. Returns the directory; remove it with removeSigningSecret().
 * Only the DUMMY/WRONG values from docs/signing/vectors.json are ever used.
 */
function useSigningSecret(string $value): string
{
    $dir = sys_get_temp_dir().'/shellseek-signing-test-'.bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    file_put_contents($dir.'/secret', $value);
    chmod($dir.'/secret', 0600);
    config(['scope_enforcer.signing_secret_file' => $dir.'/secret']);

    return $dir;
}

function removeSigningSecret(?string $dir): void
{
    if ($dir !== null && is_dir($dir)) {
        @unlink($dir.'/secret');
        @rmdir($dir);
    }
}

/**
 * The pending action created by the last POST /recon (prepare). Nothing has
 * been executed at that point; the user still has to choose Execute.
 */
function onlyPending(): App\Models\PendingAction
{
    return App\Models\PendingAction::query()->latest('created_at')->latest('id')->firstOrFail();
}
