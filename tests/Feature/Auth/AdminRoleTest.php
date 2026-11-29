<?php

use App\Models\ActivityLog;
use App\Models\User;
use App\Services\Auth\UserRegistrar;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Route;

uses(RefreshDatabase::class);

/*
| The admin flag (user decision 2026-11-29): only for managing Scope Enforcer policy profiles.
| It is set only by artisan on VM 1, is never mass-assignable and gives no access to other
| accounts' logs. The `admin` middleware is what the future profile write routes sit behind.
*/

beforeEach(function () {
    Route::middleware(['web', 'auth', 'active', 'admin'])->get('/__admin-probe', fn () => 'admin ok');
});

// ----------------------------------------------------------------- the flag

it('makes every account a normal user by default and ignores is_admin from any input', function () {
    $registered = app(UserRegistrar::class)->register(['name' => 'Sneaky', 'username' => 'sneaky', 'password' => 'test-pass-0123456789x1', 'is_admin' => true])->fresh();
    $direct = User::create(['name' => 'Direct', 'username' => 'direct', 'password' => 'test-pass-0123456789x1', 'is_admin' => true])->fresh();

    expect($registered->is_admin)->toBeFalse()->and($registered->isAdmin())->toBeFalse()
        ->and($direct->is_admin)->toBeFalse()
        ->and(User::factory()->create()->fresh()->isAdmin())->toBeFalse()
        ->and((new User)->getFillable())->not->toContain('is_admin');
});

// ------------------------------------------------------------------- artisan

it('grants and revokes the flag only through artisan, and only for an active account', function () {
    User::factory()->create(['username' => 'alice']);
    User::factory()->inactive()->create(['username' => 'bob']);

    $this->artisan('shellseek:admin-grant', ['username' => 'alice'])->expectsOutputToContain('now an admin')->assertSuccessful();
    expect(User::where('username', 'alice')->first()->isAdmin())->toBeTrue();

    $this->artisan('shellseek:admin-grant', ['username' => 'alice'])->expectsOutputToContain('already an admin')->assertSuccessful();

    $this->artisan('shellseek:admin-grant', ['username' => 'bob'])->expectsOutputToContain('not active')->assertFailed();
    expect(User::where('username', 'bob')->first()->isAdmin())->toBeFalse();

    $this->artisan('shellseek:admin-grant', ['username' => 'nobody'])->expectsOutputToContain('No account')->assertFailed();

    $this->artisan('shellseek:admin-revoke', ['username' => 'ALICE'])->expectsOutputToContain('now a normal user')->assertSuccessful();
    expect(User::where('username', 'alice')->first()->isAdmin())->toBeFalse();
    $this->artisan('shellseek:admin-revoke', ['username' => 'alice'])->expectsOutputToContain('already a normal user')->assertSuccessful();
});

it('shows the role in the account list', function () {
    User::factory()->create(['username' => 'alice', 'name' => 'Alice', 'is_admin' => false]);
    User::factory()->create(['username' => 'carol', 'name' => 'Carol'])->forceFill(['is_admin' => true])->save();

    $this->artisan('shellseek:users')->expectsOutputToContain('admin')->expectsOutputToContain('user')->assertSuccessful();
});

it('has no web route that can grant the role and registration cannot request it', function () {
    $uris = collect(Route::getRoutes()->getRoutes())->map(fn ($r) => $r->uri())->implode(' ');
    expect($uris)->not->toContain('admin-grant')->not->toContain('is_admin');

    $form = ['name' => 'Eve', 'username' => 'eve', 'password' => 'test-pass-0123456789x1', 'password_confirmation' => 'test-pass-0123456789x1'];

    // an extra field is rejected outright (RejectsUnknownFields) and no account is created
    $this->from('/register')->post('/register', $form + ['is_admin' => 1])->assertSessionHasErrors();
    expect(User::where('username', 'eve')->exists())->toBeFalse();

    // the normal form creates an inactive, non-admin account
    $this->post('/register', $form)->assertRedirect(route('login'));
    $eve = User::where('username', 'eve')->firstOrFail();
    expect($eve->isAdmin())->toBeFalse()->and($eve->isActiveAccount())->toBeFalse();
});

// ---------------------------------------------------------------- middleware

it('lets only an active admin through the admin middleware', function () {
    $this->get('/__admin-probe')->assertRedirect(route('login')); // guest

    $normal = User::factory()->create();
    $this->actingAs($normal)->get('/__admin-probe')->assertForbidden();

    $admin = User::factory()->create();
    $admin->forceFill(['is_admin' => true])->save();
    $this->actingAs($admin)->get('/__admin-probe')->assertOk()->assertSee('admin ok');
});

it('stops an admin the moment the flag is revoked or the account is deactivated', function () {
    $admin = User::factory()->create();
    $admin->forceFill(['is_admin' => true])->save();
    $this->actingAs($admin)->get('/__admin-probe')->assertOk();

    User::whereKey($admin->id)->update(['is_admin' => false]);
    $this->actingAs($admin->fresh())->get('/__admin-probe')->assertForbidden();

    User::whereKey($admin->id)->update(['is_admin' => true, 'is_active' => false]);
    $this->actingAs($admin->fresh())->get('/__admin-probe')->assertRedirect(route('login')); // `active` runs first
});

// ------------------------------------------- admin does not widen log access

it('gives an admin no access to other accounts\' logs', function () {
    $alice = User::factory()->create();
    $admin = User::factory()->create();
    $admin->forceFill(['is_admin' => true])->save();
    $log = ownedBy(ActivityLog::create(['instruction' => 'alice secret instruction', 'stage' => 'validate', 'outcome' => 'denied', 'decision' => 'DENY']), $alice);

    $this->actingAs($admin)->get('/history')->assertOk()->assertDontSee('alice secret instruction');
    $this->actingAs($admin)->get('/recon/'.$log->id)->assertNotFound();
    $this->actingAs($admin)->get('/validations/'.$log->id)->assertNotFound();
    $this->actingAs($admin)->delete('/history/'.$log->id)->assertNotFound();
    expect(ActivityLog::find($log->id))->not->toBeNull();
});
