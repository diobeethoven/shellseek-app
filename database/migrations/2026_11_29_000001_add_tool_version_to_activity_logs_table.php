<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * First line of the tool's own version output (catalog `version_args`), kept
     * for audit only. Nullable: old rows and commands that never ran stay valid.
     */
    public function up(): void
    {
        Schema::table('activity_logs', function (Blueprint $table) {
            $table->string('tool_version', 128)->nullable()->after('execution_reason');
        });
    }

    public function down(): void
    {
        Schema::table('activity_logs', function (Blueprint $table) {
            $table->dropColumn('tool_version');
        });
    }
};
