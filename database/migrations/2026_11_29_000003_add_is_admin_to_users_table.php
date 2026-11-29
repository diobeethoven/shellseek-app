<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Admin flag (user decision 2026-11-29): only for managing Scope Enforcer policy profiles.
     * It gives no access to other accounts' logs. Set only by artisan on VM 1, never mass-assigned
     * and never settable at registration. Default false, so every existing account stays a normal user.
     */
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->boolean('is_admin')->default(false)->after('is_active');
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table) {
            $table->dropColumn('is_admin');
        });
    }
};
