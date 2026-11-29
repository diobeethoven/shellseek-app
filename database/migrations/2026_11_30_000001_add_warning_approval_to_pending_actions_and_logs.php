<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Human approval of a WARNING (phase 4). Every column is nullable, so existing rows stay valid.
 *
 * pending_actions: `approvable` (from VM 2, WARNING only), `approval_state` (null | requesting | granted),
 * `approval` (the signed approval authorization, hidden, server side only) and `approved_at`.
 * activity_logs: what was asked and what came back, for the audit trail (never the signature).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('pending_actions', function (Blueprint $table) {
            $table->boolean('approvable')->nullable()->after('execution_allowed');
            $table->string('approval_state', 16)->nullable()->after('approvable');
            $table->json('approval')->nullable()->after('approval_state');
            $table->timestamp('approved_at')->nullable()->after('approval');
        });

        Schema::table('activity_logs', function (Blueprint $table) {
            $table->boolean('approvable')->nullable()->after('confirmed_at');
            $table->string('approval_status', 24)->nullable()->after('approvable');
            $table->string('approved_by', 64)->nullable()->after('approval_status');
            $table->timestamp('approved_at')->nullable()->after('approved_by');
            $table->string('approval_profile_id', 64)->nullable()->after('approved_at');
            $table->string('approval_policy_sha256', 64)->nullable()->after('approval_profile_id');
            $table->boolean('approval_policy_changed')->nullable()->after('approval_policy_sha256');
        });
    }

    public function down(): void
    {
        Schema::table('pending_actions', function (Blueprint $table) {
            $table->dropColumn(['approvable', 'approval_state', 'approval', 'approved_at']);
        });
        Schema::table('activity_logs', function (Blueprint $table) {
            $table->dropColumn(['approvable', 'approval_status', 'approved_by', 'approved_at', 'approval_profile_id', 'approval_policy_sha256', 'approval_policy_changed']);
        });
    }
};
