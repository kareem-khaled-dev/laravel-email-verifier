<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('ev_assessments', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('exact_key', 96)->index();
            $table->string('normalized_key', 96)->index();
            $table->string('domain', 255)->index();
            $table->string('workflow', 48)->index();
            $table->string('mode', 16)->default('shadow');
            $table->string('existence_state', 48)->index();
            $table->string('not_evaluated_reason', 64)->nullable();
            $table->string('action', 48)->index();
            $table->decimal('propensity', 6, 5)->default(1.00000);
            $table->boolean('is_holdout')->default(false);
            $table->string('provider_family', 64)->nullable()->index();
            $table->string('registry_version', 32)->nullable();
            $table->string('account_id', 128)->nullable()->index();
            $table->unsignedInteger('email_version')->default(1);
            $table->json('risk_tags')->nullable();
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('created_at')->useCurrent()->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ev_assessments');
    }
};
