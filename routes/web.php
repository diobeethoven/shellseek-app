<?php

use App\Http\Controllers\Auth\LoginController;
use App\Http\Controllers\Auth\RegisterController;
use App\Http\Controllers\ChatController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\HistoryController;
use App\Http\Controllers\PendingActionController;
use App\Http\Controllers\PolicyProfileController;
use App\Http\Controllers\ScopeEnforcerController;
use App\Http\Controllers\SettingsController;
use App\Http\Controllers\StatusController;
use App\Http\Controllers\ValidationController;
use App\Http\Middleware\EnsureRegistrationEnabled;
use Illuminate\Support\Facades\Route;

// ------------------------------------------------------------ accounts (guests)
Route::middleware('guest')->group(function () {
    Route::get('/login', [LoginController::class, 'create'])->name('login');
    // per (username + IP) attempt limit lives in LoginRequest; this caps raw request volume per IP
    Route::post('/login', [LoginController::class, 'store'])->middleware('throttle:30,1')->name('login.store');

    Route::middleware(EnsureRegistrationEnabled::class)->group(function () {
        Route::get('/register', [RegisterController::class, 'create'])->name('register');
        Route::post('/register', [RegisterController::class, 'store'])->middleware('throttle:register')->name('register.store');
    });
});

Route::post('/logout', [LoginController::class, 'destroy'])->middleware('auth')->name('logout');

// ------------------------------------------------------------ application
// Everything below requires a signed-in, active account (fail-closed). Login
// only controls access to the app; the Scope Enforcer still checks every
// command. Guarded by tests/Feature/Auth/RouteProtectionTest.php.
Route::middleware(['auth', 'active'])->group(function () {
    Route::get('/', DashboardController::class)->name('dashboard');

    Route::get('/recon', [ChatController::class, 'index'])->name('recon.index');
    Route::post('/recon', [ChatController::class, 'store'])
        ->middleware('throttle:10,1')
        ->name('recon.store');
    Route::get('/recon/{log}', [ChatController::class, 'show'])->whereNumber('log')->name('recon.show');

    // Execute / Edit / Cancel on a validated command (state and authorization stay on the server)
    Route::prefix('/recon/pending/{pending}')->where(['pending' => '[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{26}'])->middleware('throttle:30,1')->group(function () {
        Route::get('/', [PendingActionController::class, 'show'])->name('pending.show');
        Route::post('/approve', [PendingActionController::class, 'approve'])->name('pending.approve');
        Route::post('/execute', [PendingActionController::class, 'execute'])->name('pending.execute');
        Route::post('/edit', [PendingActionController::class, 'edit'])->name('pending.edit');
        Route::post('/cancel', [PendingActionController::class, 'cancel'])->name('pending.cancel');
    });

    Route::get('/validations', [ValidationController::class, 'index'])->name('validations.index');
    Route::get('/validations/{log}', [ValidationController::class, 'show'])->whereNumber('log')->name('validations.show');

    Route::get('/history', [HistoryController::class, 'index'])->name('history.index');
    Route::middleware('throttle:60,1')->group(function () {
        Route::post('/history/{log}/archive', [HistoryController::class, 'archive'])->whereNumber('log')->name('history.archive');
        Route::post('/history/{log}/restore', [HistoryController::class, 'restore'])->whereNumber('log')->name('history.restore');
        Route::delete('/history/{log}', [HistoryController::class, 'destroy'])->whereNumber('log')->name('history.destroy');
    });
    Route::get('/status', StatusController::class)->name('status');
    Route::get('/settings', SettingsController::class)->name('settings');

    // Scope Enforcer tab: read-only pages (GET only; no write routes)
    Route::prefix('/scope-enforcer')->name('scope-enforcer.')->controller(ScopeEnforcerController::class)->group(function () {
        Route::get('/', 'status')->name('status');
        Route::get('/tools', 'tools')->name('tools');
        Route::get('/decisions', 'decisions')->name('decisions');
        Route::get('/profiles', 'profiles')->name('profiles');
    });

    // Policy profile pages. Reads: any signed-in account. Forms and writes: admin only (the `admin` middleware runs
    // after auth + active and answers 403 before any call to the Scope Enforcer admin API).
    Route::controller(PolicyProfileController::class)->prefix('/scope-enforcer/profiles')->name('scope-enforcer.profiles.')
        ->where(['profile' => '[a-z0-9][a-z0-9_.\-]{0,63}', 'version' => '[0-9A-Za-z][0-9A-Za-z._+\-]{0,31}'])
        ->group(function () {
            Route::get('/audit', 'audit')->name('audit');
            Route::get('/guide', 'guide')->name('guide');
            Route::get('/{profile}/{version}', 'show')->name('show');

            Route::middleware('admin')->group(function () {
                Route::get('/upload', 'uploadForm')->name('upload');
                Route::get('/compare', 'compareForm')->name('compare');
                Route::get('/{profile}/{version}/derive', 'deriveForm')->name('derive.form');
                Route::get('/{profile}/{version}/activate', 'activateForm')->name('activate.form');
                Route::get('/{profile}/{version}/evaluate', 'evaluateForm')->name('evaluate.form');

                Route::middleware('throttle:20,1')->group(function () {
                    Route::post('/validate', 'validateFile')->name('validate');
                    Route::post('/compare', 'compareEvaluate')->name('compare.evaluate');
                    Route::post('/{profile}/{version}/derive', 'derive')->name('derive');
                    Route::post('/', 'upload')->name('store');
                    Route::post('/{profile}/{version}/activate', 'activate')->name('activate');
                    Route::post('/{profile}/{version}/archive', 'archive')->name('archive');
                    Route::delete('/{profile}/{version}', 'trash')->name('trash');
                    Route::post('/{profile}/{version}/evaluate', 'evaluate')->name('evaluate');
                });
            });
        });
});
