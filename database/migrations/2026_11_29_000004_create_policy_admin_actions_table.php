<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Local audit of what each admin did on the Scope Enforcer policy profiles (upload, validate, activate, archive,
     * trash, evaluate). The Scope Enforcer's own audit only knows the fixed actor label `laravel-admin`; this table
     * says WHICH local admin acted. A row is written BEFORE the call (result "pending") and completed after it; if it
     * cannot be written, nothing is sent to VM 2. No token, no file content, no user data is sent to VM 2.
     */
    public function up(): void
    {
        Schema::create('policy_admin_actions', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $table->string('action', 24);
            $table->string('profile_id', 64)->nullable();
            $table->string('version', 32)->nullable();
            $table->string('sha256', 64)->nullable();
            $table->string('result', 24)->default('pending');
            $table->unsignedSmallInteger('http_status')->nullable();
            $table->string('code', 64)->nullable();
            $table->string('reason', 200)->nullable();
            $table->timestamps();
            $table->index(['created_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('policy_admin_actions');
    }
};
