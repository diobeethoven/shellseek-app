<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Server-side state of a validated command that waits for the user's
     * Execute / Edit / Cancel. The signed authorization lives only here; it is
     * never sent to the browser. New table: existing data is untouched.
     */
    public function up(): void
    {
        Schema::create('pending_actions', function (Blueprint $table) {
            $table->ulid('id')->primary();
            $table->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $table->foreignId('activity_log_id')->nullable()->constrained('activity_logs')->nullOnDelete();
            $table->foreignUlid('parent_id')->nullable()->constrained('pending_actions')->nullOnDelete();

            $table->string('request_id', 64)->unique();
            $table->text('tool');
            $table->text('action');
            $table->text('target');
            $table->json('parameters');

            // Scope Enforcer decision (display + the data the ExecutionGate re-verifies)
            $table->string('decision', 16);
            $table->string('risk_level', 16)->nullable();
            $table->boolean('execution_allowed')->default(false);
            $table->string('policy_version', 64)->nullable();
            $table->string('origin', 16);
            $table->string('failure_code', 64)->nullable();
            $table->json('reasons')->nullable();
            $table->json('reason_details')->nullable(); // display only
            $table->json('checks')->nullable();          // display only
            $table->json('validation')->nullable();
            $table->json('authorization')->nullable();   // server-side only (model $hidden)
            $table->unsignedBigInteger('expires_at')->nullable();

            // pending | executed | refused | cancelled | superseded | expired
            $table->string('status', 16)->default('pending')->index();
            $table->timestamp('status_changed_at')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('pending_actions');
    }
};
