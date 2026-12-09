<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Cache;
use Throwable;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Data\ExistenceState;
use THorizons\EmailVerifier\Data\NotEvaluatedReason;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Support\PendingDecisionScoper;

/**
 * Workload-isolated async pre-send verification job with double-checked singleflight
 * deduplication, account-isolated shared caching (zero cross-account leakage),
 * optimistic email_version concurrency guard, and guaranteed terminal pending writes
 * (resolves R13, R14, R18, Bug #9 & Bug #15).
 */
final class VerifyEmailPreSendJob implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public int $tries = 2;

    public function __construct(
        public string $email,
        public string $workflow,
        public string $accountId,
        public int $emailVersion = 1,
        public ?string $pinnedProbeIp = null,
        public ?string $pinnedMailFrom = null
    ) {
        $queueName = $workflow === WorkflowClass::MARKETING_BULK
            ? (string) config('email-verifier.probe.queues.bulk', 'ev-bulk-low')
            : (string) config('email-verifier.probe.queues.signup', 'ev-signup-priority');

        $this->onQueue($queueName);
    }

    public function handle(EmailVerifierInterface $verifier, ?VerificationStoreInterface $store = null): void
    {
        if ($store !== null && $this->emailVersion < $store->getAccountEmailVersion($this->accountId)) {
            return; // Stale job superseded by a newer email edit
        }

        $singleflightHash = hash('sha256', $this->email . '|' . $this->workflow);
        $lockKey = 'ev:singleflight:' . $singleflightHash;
        $sharedResultKey = 'ev:singleflight_result:' . $singleflightHash;
        $pendingKey = 'ev:pending_decision:' . $this->accountId . ':' . $this->emailVersion;

        // Bug #9: Fast-path check BEFORE lock so concurrent/back-to-back jobs reuse result without re-probing
        $existingShared = Cache::get($sharedResultKey);
        if (is_array($existingShared)) {
            Cache::put($pendingKey, PendingDecisionScoper::scopeToAccount($existingShared, $this->accountId, $this->emailVersion), 300);
            return;
        }

        $lock = Cache::lock($lockKey, 15);
        $acquired = false;

        try {
            $acquired = (bool) $lock->block(5);
        } catch (Throwable $e) {
            $acquired = false;
        }

        if (!$acquired) {
            $shared = Cache::get($sharedResultKey);
            if (is_array($shared)) {
                Cache::put($pendingKey, PendingDecisionScoper::scopeToAccount($shared, $this->accountId, $this->emailVersion), 300);
                return;
            }
            $this->writeFailOpenDecision($pendingKey, NotEvaluatedReason::GATE_TIMEOUT_FAIL_OPEN);
            return;
        }

        try {
            // Bug #9: Double-checked singleflight AFTER acquiring lock — if the previous lock holder
            // just populated $sharedResultKey, reuse it instead of probing the remote MX a second time!
            $sharedAfterLock = Cache::get($sharedResultKey);
            if (is_array($sharedAfterLock)) {
                Cache::put($pendingKey, PendingDecisionScoper::scopeToAccount($sharedAfterLock, $this->accountId, $this->emailVersion), 300);
                return;
            }

            if ($store !== null && $this->emailVersion < $store->getAccountEmailVersion($this->accountId)) {
                return;
            }

            $decision = $verifier->evaluateAsync(
                email: $this->email,
                workflow: $this->workflow,
                accountId: $this->accountId,
                emailVersion: $this->emailVersion,
                pinnedProbeIp: $this->pinnedProbeIp,
                pinnedMailFrom: $this->pinnedMailFrom
            );

            $fullPayload = $decision->toArray();
            // Bug #9: Strip account-specific identifiers before caching in the shared singleflight entry
            $accountAgnosticShared = PendingDecisionScoper::stripAccountFields($fullPayload);

            Cache::put($sharedResultKey, $accountAgnosticShared, 30);
            Cache::put($pendingKey, PendingDecisionScoper::scopeToAccount($accountAgnosticShared, $this->accountId, $this->emailVersion), 300);
        } finally {
            $lock->release();
        }
    }

    public function failed(?Throwable $exception = null): void
    {
        $pendingKey = 'ev:pending_decision:' . $this->accountId . ':' . $this->emailVersion;
        $this->writeFailOpenDecision($pendingKey, NotEvaluatedReason::INFRASTRUCTURE_ERROR);
    }

    /**
     * Removes account-specific identifiers so shared singleflight cache entries
     * can never leak one account's metadata into another account (Bug #9).
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public static function stripAccountFields(array $payload): array
    {
        unset($payload['account_id'], $payload['email_version']);
        return $payload;
    }

    /**
     * Attaches ONLY the current job's own account_id and email_version.
     *
     * @param array<string, mixed> $sharedPayload
     * @return array<string, mixed>
     */
    public static function scopePayloadToAccount(array $sharedPayload, string $accountId, int $emailVersion): array
    {
        $scoped = self::stripAccountFields($sharedPayload);
        $scoped['account_id'] = $accountId;
        $scoped['email_version'] = $emailVersion;
        return $scoped;
    }

    private function writeFailOpenDecision(string $pendingKey, string $reason): void
    {
        Cache::put($pendingKey, [
            'workflow' => $this->workflow,
            'existence_state' => ExistenceState::NOT_EVALUATED,
            'not_evaluated_reason' => $reason,
            'action' => PolicyAction::ALLOW_SEND,
            'account_id' => $this->accountId,
            'email_version' => $this->emailVersion,
        ], 300);
    }
}
