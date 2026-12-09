<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('ev_mailbox_memory', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('exact_key', 96)->unique();
            $table->string('normalized_key', 96)->index();
            $table->string('domain', 255)->index();
            $table->unsignedInteger('nonexistent_obs_count')->default(0);
            $table->json('nonexistent_paths')->nullable();
            $table->timestamp('first_nonexistent_at')->nullable();
            $table->timestamp('last_nonexistent_at')->nullable();
            $table->timestamp('last_delivered_at')->nullable();
            $table->timestamp('human_confirmed_at')->nullable();
            $table->timestamp('oidc_verified_until')->nullable();
            $table->unsignedInteger('impaired_count')->default(0);
            $table->timestamp('first_impaired_at')->nullable();
            $table->timestamp('last_impaired_at')->nullable();
            $table->timestamp('impaired_suppressed_until')->nullable()->index();
            $table->unsignedTinyInteger('escalation_level')->default(0);
            $table->timestamp('suppressed_until')->nullable()->index();
            $table->boolean('re_opt_in_required')->default(false);
            $table->boolean('is_tombstone')->default(false);
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ev_mailbox_memory');
    }
};
