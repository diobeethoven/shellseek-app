<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Records the user's confirmation step: confirmed | cancelled | edited |
     * superseded | expired | revalidated. Nullable, so old rows stay valid.
     */
    public function up(): void
    {
        Schema::table('activity_logs', function (Blueprint $table) {
            $table->string('confirmation', 16)->nullable()->after('revalidated');
            $table->timestamp('confirmed_at')->nullable()->after('confirmation');
        });
    }

    public function down(): void
    {
        Schema::table('activity_logs', function (Blueprint $table) {
            $table->dropColumn(['confirmation', 'confirmed_at']);
        });
    }
};
