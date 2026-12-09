<?php

use Illuminate\Support\Facades\Route;
use THorizons\EmailVerifier\Http\Controllers\HumanConfirmController;
use THorizons\EmailVerifier\Http\Controllers\PendingVerificationController;
use THorizons\EmailVerifier\Http\Controllers\WebhookController;
use THorizons\EmailVerifier\Http\Middleware\AllowEspWebhookIps;
use THorizons\EmailVerifier\Http\Middleware\VerifyEspWebhookSignature;

Route::prefix((string) config('email-verifier.routes.prefix', 'email-verifier'))
    ->group(function (): void {
        Route::post('/webhooks/{driver?}', [WebhookController::class, 'handle'])
            ->middleware([AllowEspWebhookIps::class, VerifyEspWebhookSignature::class])
            ->name('email-verifier.webhooks.handle');

        // Bug #9: 'web' middleware ensures CSRF protection on human-only POST confirmation
        Route::middleware((array) config('email-verifier.routes.web_middleware', ['web']))
            ->group(function (): void {
                Route::get('/confirm/{token}', [HumanConfirmController::class, 'show'])
                    ->name('email-verifier.confirm.show');

                Route::post('/confirm/{token}', [HumanConfirmController::class, 'confirm'])
                    ->name('email-verifier.confirm.submit');

                // Bug #8: Session-/user-bound opaque pendingToken prevents IDOR enumeration/takeover
                Route::get('/pending/{pendingToken}', [PendingVerificationController::class, 'status'])
                    ->name('email-verifier.pending.status');

                Route::patch('/pending/{pendingToken}', [PendingVerificationController::class, 'updateEmail'])
                    ->name('email-verifier.pending.update');
            });
    });
