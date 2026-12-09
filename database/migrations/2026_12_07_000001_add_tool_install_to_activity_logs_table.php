<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('activity_logs', function (Blueprint $table) {
            // Audit only: how an install of the missing tool ended (installed, sudo_not_ready, failed, ...).
            $table->string('tool_install_status', 32)->nullable();
            $table->timestamp('tool_install_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('activity_logs', function (Blueprint $table) {
            $table->dropColumn(['tool_install_status', 'tool_install_at']);
        });
    }
};
