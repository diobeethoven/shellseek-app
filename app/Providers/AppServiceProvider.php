<?php

namespace App\Providers;

use App\Services\Execution\ApprovalSignatureVerifier;
use App\Services\Execution\HmacSignatureVerifier;
use App\Services\Execution\ProcessRunner;
use App\Services\Execution\ProcessToolVersionProbe;
use App\Services\Execution\SignatureVerifier;
use App\Services\Execution\SymfonyProcessRunner;
use App\Services\Execution\ToolVersionProbe;
use App\Services\Recon\DisabledWarningApproval;
use App\Services\Recon\EnabledWarningApproval;
use App\Services\Recon\WarningApprovalPolicy;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        // HMAC-SHA256 verifier ported from the backend's signing.py (docs/signing/).
        // Without a readable signing secret file it reports Unavailable, so
        // nothing can execute (fail-closed).
        $this->app->singleton(SignatureVerifier::class, HmacSignatureVerifier::class);
        $this->app->singleton(ApprovalSignatureVerifier::class, HmacSignatureVerifier::class);

        // WARNING is held. Human approval (phase 4) exists only when WARNING_APPROVAL_ENABLED=true; it is read on the
        // first resolution, so the switch can only be on if the configuration says exactly `true`.
        $this->app->singleton(WarningApprovalPolicy::class, fn () => config('approval.enabled') === true
            ? new EnabledWarningApproval
            : new DisabledWarningApproval);

        // The only class allowed to start a process (argv array, no shell).
        $this->app->singleton(ProcessRunner::class, SymfonyProcessRunner::class);

        // Audit-only tool version (fixed catalog arguments, after a command ran).
        $this->app->singleton(ToolVersionProbe::class, ProcessToolVersionProbe::class);
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        // Registration attempts per IP (config/auth_app.php).
        RateLimiter::for('register', fn (Request $request) => Limit::perMinute(
            max(1, (int) config('auth_app.register_max_attempts', 5))
        )->by('register|'.$request->ip()));
    }
}
