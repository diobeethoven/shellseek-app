<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Which policy profile and which policy file (SHA-256) the Scope Enforcer decided under, as
     * reported in each validation response. Audit and display only. Nullable: rows from before the
     * backend sent these fields stay valid and are shown as "not available". pending_actions keeps
     * them too, because the ExecutionGate re-verifies the stored decision at Execute time.
     */
    public function up(): void
    {
        foreach (['activity_logs', 'pending_actions'] as $table) {
            Schema::table($table, function (Blueprint $t) {
                $t->string('profile_id', 64)->nullable()->after('policy_version');
                $t->string('policy_sha256', 64)->nullable()->after('profile_id');
            });
        }
    }

    public function down(): void
    {
        foreach (['activity_logs', 'pending_actions'] as $table) {
            Schema::table($table, function (Blueprint $t) {
                $t->dropColumn(['profile_id', 'policy_sha256']);
            });
        }
    }
};
