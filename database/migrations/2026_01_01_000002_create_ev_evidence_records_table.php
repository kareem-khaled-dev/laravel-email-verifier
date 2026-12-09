<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('ev_evidence_records', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('assessment_id', 64)->nullable()->index();
            $table->string('exact_key', 96)->index();
            $table->string('normalized_key', 96)->index();
            $table->string('domain', 255)->index();
            $table->string('stage', 32)->index();
            $table->string('independence_group', 48)->index();
            $table->string('evidence_class', 64)->index();
            $table->string('polarity', 32);
            $table->string('confidence', 16)->default('MEDIUM');
            $table->unsignedSmallInteger('raw_code')->nullable();
            $table->string('enhanced_status', 16)->nullable();
            $table->string('raw_excerpt', 512)->nullable();
            $table->string('probe_ip', 64)->nullable()->index();
            $table->string('provider_family', 64)->nullable()->index();
            $table->boolean('is_voided')->default(false)->index();
            $table->boolean('is_suspect_storm')->default(false)->index();
            $table->timestamp('observed_at')->useCurrent()->index();
            $table->timestamp('expires_at')->nullable()->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ev_evidence_records');
    }
};
