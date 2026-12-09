<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Jobs\VerifyEmailPreSendJob;

/**
 * Session-bound pending verification UX endpoints (resolves R11, R14, Bugs #8, #14 & #15).
 * - Requires an opaque, server-issued pending token bound to the caller's session or auth user ID.
 * - Atomically increments email_version via store->incrementAccountEmailVersion().
 * - Never hangs in PENDING forever: falls back to ALLOW_SEND after pending_timeout_seconds.
 */
final class PendingVerificationController
{
    public function __construct(
        private VerificationStoreInterface $store
    ) {
    }

    /**
     * Issue a session- or user-bound opaque pending token for a newly created account.
     */
    public static function issuePendingToken(
        string $accountId,
        ?string $sessionId = null,
        ?string $authUserId = null,
        int $ttlSeconds = 1800
    ): string {
        $token = bin2hex(random_bytes(24));
        Cache::put('ev:pending_token:' . $token, [
            'account_id' => $accountId,
            'session_id' => $sessionId,
            'auth_user_id' => $authUserId,
            'created_at' => time(),
        ], $ttlSeconds);

        return $token;
    }

    public function status(Request $request, string $pendingToken): JsonResponse
    {
        $resolved = $this->authorizePendingToken($request, $pendingToken);
        if ($resolved instanceof JsonResponse) {
            return $resolved;
        }

        $accountId = (string) $resolved['account_id'];
        $version = $this->store->getAccountEmailVersion($accountId);
        $decision = Cache::get('ev:pending_decision:' . $accountId . ':' . $version);

        if (is_array($decision)) {
            return response()->json([
                'email_version' => $version,
                'status' => (string) ($decision['action'] ?? PolicyAction::ALLOW_SEND),
                'decision' => $decision,
            ]);
        }

        // Bug #15: Prevent infinite PENDING state if a job died or timed out
        $timeoutSeconds = (int) config('email-verifier.workflows.account_signup.pending_timeout_seconds', 15);
        $startedAt = (int) ($resolved['updated_at'] ?? $resolved['created_at'] ?? time());
        if ((time() - $startedAt) >= $timeoutSeconds) {
            return response()->json([
                'email_version' => $version,
                'status' => PolicyAction::ALLOW_SEND,
                'timed_out_fail_open' => true,
                'decision' => null,
            ]);
        }

        return response()->json([
            'email_version' => $version,
            'status' => 'PENDING',
            'decision' => null,
        ]);
    }

    public function updateEmail(Request $request, string $pendingToken): JsonResponse
    {
        $resolved = $this->authorizePendingToken($request, $pendingToken);
        if ($resolved instanceof JsonResponse) {
            return $resolved;
        }

        $newEmail = trim((string) $request->input('email', ''));
        if ($newEmail === '') {
            return response()->json(['error' => 'Email address is required.'], 422);
        }

        $accountId = (string) $resolved['account_id'];

        // Bug #14: Atomic increment prevents two concurrent requests getting the same email_version
        $nextVersion = $this->store->incrementAccountEmailVersion($accountId);

        // Reset pending timeout clock for the new version
        $resolved['updated_at'] = time();
        Cache::put('ev:pending_token:' . $pendingToken, $resolved, 1800);

        VerifyEmailPreSendJob::dispatch(
            email: $newEmail,
            workflow: WorkflowClass::ACCOUNT_SIGNUP,
            accountId: $accountId,
            emailVersion: $nextVersion
        );

        return response()->json([
            'email_version' => $nextVersion,
            'status' => 'REVERIFICATION_QUEUED',
        ]);
    }

    /**
     * Enforces strict ownership check on the pending token (Bug #8).
     *
     * @return array<string, mixed>|JsonResponse
     */
    private function authorizePendingToken(Request $request, string $pendingToken)
    {
        if (!preg_match('/^[a-f0-9]{48}$/', $pendingToken)) {
            return response()->json(['error' => 'Invalid pending verification token.'], 404);
        }

        $record = Cache::get('ev:pending_token:' . $pendingToken);
        if (!is_array($record) || !isset($record['account_id'])) {
            return response()->json(['error' => 'Pending verification token expired or not found.'], 404);
        }

        $boundSession = isset($record['session_id']) && is_string($record['session_id']) ? $record['session_id'] : null;
        $boundUser = isset($record['auth_user_id']) && is_string($record['auth_user_id']) ? $record['auth_user_id'] : null;

        // Require at least one ownership binding (session or authenticated user)
        if ($boundSession === null && $boundUser === null) {
            return response()->json(['error' => 'Unbound pending verification token rejected.'], 403);
        }

        $callerSession = $request->hasSession() ? $request->session()->getId() : null;
        $callerUser = $request->user() !== null ? (string) $request->user()->getAuthIdentifier() : null;

        $sessionMatches = $boundSession !== null && $callerSession !== null && hash_equals($boundSession, $callerSession);
        $userMatches = $boundUser !== null && $callerUser !== null && hash_equals($boundUser, $callerUser);

        if (!$sessionMatches && !$userMatches) {
            return response()->json(['error' => 'Forbidden: token does not belong to current session or user.'], 403);
        }

        return $record;
    }
}
