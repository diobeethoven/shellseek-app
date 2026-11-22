<?php

use App\Services\Execution\HmacSignatureVerifier;
use App\Services\Execution\ProcessRunner;
use App\Services\Execution\SignatureVerifier;
use App\Services\Execution\SymfonyProcessRunner;
use App\Services\Recon\DisabledWarningApproval;
use App\Services\Recon\WarningApprovalPolicy;

/*
| Regression guard: these bindings were once lost from AppServiceProvider,
| which made POST /recon fail with HTTP 500. The verifier is the HMAC one
| (stage 3); without a readable signing secret it refuses everything.
*/

it('binds the fail-closed production implementations', function (string $abstract, string $concrete) {
    expect(app($abstract))->toBeInstanceOf($concrete)
        ->and(app($abstract))->toBe(app($abstract)); // singleton
})->with([
    'signature verifier (HMAC, stage 3)' => [SignatureVerifier::class, HmacSignatureVerifier::class],
    'warning approval (disabled)' => [WarningApprovalPolicy::class, DisabledWarningApproval::class],
    'process runner (argv only)' => [ProcessRunner::class, SymfonyProcessRunner::class],
]);
