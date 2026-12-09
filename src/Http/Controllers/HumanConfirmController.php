<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\View\View;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;

/**
 * Human-only email confirmation controller (resolves R10 & Bug #9).
 * - GET renders a confirmation button and records a SERVER-SIDE rendered_at timestamp in Cache.
 * - POST validates the server-side rendered_at timestamp (never trusting client hidden fields),
 *   rejects empty/scanner user-agents, and records a clean human ground-truth label.
 */
final class HumanConfirmController
{
    public function __construct(
        private EmailVerifierInterface $verifier
    ) {
    }

    public function show(string $token): View
    {
        $cacheKey = 'ev:confirm_token:' . $token;
        $record = Cache::get($cacheKey);
        if (is_array($record) && !isset($record['rendered_at'])) {
            $record['rendered_at'] = time();
            Cache::put($cacheKey, $record, 3600);
        }

        return view('email-verifier::confirm-email', [
            'actionUrl' => route('email-verifier.confirm.submit', ['token' => $token]),
            'renderedAt' => is_array($record) ? (int) ($record['rendered_at'] ?? time()) : time(),
        ]);
    }

    public function confirm(Request $request, string $token): JsonResponse
    {
        $cacheKey = 'ev:confirm_token:' . $token;
        $record = Cache::get($cacheKey);
        if (!is_array($record) || !isset($record['email'])) {
            return response()->json(['confirmed' => false, 'error' => 'Invalid or expired token.'], 404);
        }

        // Bug #9: Use ONLY server-side rendered_at recorded on GET show(), never client-supplied input
        $serverRenderedAt = isset($record['rendered_at']) && is_numeric($record['rendered_at'])
            ? (int) $record['rendered_at']
            : null;

        $confirmed = $this->verifier->recordHumanConfirmation(
            email: (string) $record['email'],
            accountId: isset($record['account_id']) ? (string) $record['account_id'] : null,
            telemetry: [
                'method' => $request->method(),
                'user_agent' => (string) $request->userAgent(),
                'ip' => (string) $request->ip(),
                'rendered_at' => $serverRenderedAt,
            ]
        );

        if (!$confirmed) {
            return response()->json(['confirmed' => false, 'reason' => 'Automated scanner, missing page render, or rapid submission rejected.'], 422);
        }

        Cache::forget($cacheKey);
        return response()->json(['confirmed' => true]);
    }
}
