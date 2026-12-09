<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('ev_domain_metrics', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('domain', 255);
            $table->timestamp('bucket_hour');
            $table->unsignedInteger('sent_count')->default(0);
            $table->unsignedInteger('delivered_count')->default(0);
            $table->unsignedInteger('nonexistent_count')->default(0);
            $table->unsignedInteger('known_good_nonexistent_count')->default(0);
            $table->unsignedInteger('policy_reject_count')->default(0);
            $table->boolean('storm_active')->default(false);
            $table->timestamp('catch_all_detected_until')->nullable();
            $table->timestamps();

            $table->unique(['domain', 'bucket_hour']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ev_domain_metrics');
    }
};
