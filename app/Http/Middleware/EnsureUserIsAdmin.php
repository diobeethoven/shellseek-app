<?php

namespace App\Http\Middleware;

use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Runs after "auth" and "active" on the write routes of the policy-profile pages.
 * Fail-closed: anything other than an admin account gets 403 before the controller runs,
 * so no call to the Scope Enforcer admin API is ever made on behalf of a normal user.
 * The role is read from the database on every request (no session copy), so a revoked
 * admin loses access on the next request.
 */
class EnsureUserIsAdmin
{
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if ($user instanceof User && $user->isActiveAccount() && $user->isAdmin()) {
            return $next($request);
        }

        abort(403, 'This action is only available to an admin account.');
    }
}
