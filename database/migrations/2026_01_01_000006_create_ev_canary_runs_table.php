<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('ev_canary_runs', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('provider_family', 64)->index();
            $table->string('probe_ip', 64)->index();
            $table->string('canary_id', 64);
            $table->boolean('passed')->index();
            $table->unsignedSmallInteger('raw_code')->nullable();
            $table->string('enhanced_status', 16)->nullable();
            $table->string('raw_reply', 512)->nullable();
            $table->timestamp('checked_at')->useCurrent()->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ev_canary_runs');
    }
};
