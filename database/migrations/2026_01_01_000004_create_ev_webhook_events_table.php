<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('ev_webhook_events', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('esp_provider', 32);
            $table->string('esp_event_id', 128);
            $table->string('event_type', 48)->index();
            $table->string('exact_key', 96)->nullable()->index();
            $table->string('message_id', 191)->nullable()->index();
            $table->string('assessment_id', 64)->nullable()->index();
            $table->boolean('is_esp_suppressed')->default(false);
            $table->timestamp('event_timestamp')->index();
            $table->string('status', 32)->default('processed')->index();
            $table->text('error_message')->nullable();
            $table->json('raw_payload')->nullable();
            $table->timestamps();

            $table->unique(['esp_provider', 'esp_event_id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ev_webhook_events');
    }
};
