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
use THorizons\EmailVerifier\Data\ExistenceState;
use THorizons\EmailVerifier\Data\NotEvaluatedReason;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\WorkflowClass;

/**
 * Workload-isolated async pre-send verification job with singleflight
 * deduplication, optimistic email_version concurrency guard, and guaranteed
 * terminal pending decision write so UI never hangs in PENDING forever (R13, R14, R18, Bug #15).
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

    public function handle(EmailVerifierInterface $verifier): void
    {
        $singleflightHash = hash('sha256', $this->email . '|' . $this->workflow);
        $lockKey = 'ev:singleflight:' . $singleflightHash;
        $sharedResultKey = 'ev:singleflight_result:' . $singleflightHash;
        $pendingKey = 'ev:pending_decision:' . $this->accountId . ':' . $this->emailVersion;

        $lock = Cache::lock($lockKey, 15);
        $acquired = false;

        try {
            // Bug #15: Wait briefly for in-flight singleflight owner instead of returning empty
            $acquired = (bool) $lock->block(5);
        } catch (Throwable $e) {
            $acquired = false;
        }

        if (!$acquired) {
            // Reuse shared singleflight result if available, else fail open so UI never hangs
            $shared = Cache::get($sharedResultKey);
            if (is_array($shared)) {
                Cache::put($pendingKey, $shared, 300);
                return;
            }
            $this->writeFailOpenDecision($pendingKey, NotEvaluatedReason::GATE_TIMEOUT_FAIL_OPEN);
            return;
        }

        try {
            $decision = $verifier->evaluateAsync(
                email: $this->email,
                workflow: $this->workflow,
                accountId: $this->accountId,
                emailVersion: $this->emailVersion,
                pinnedProbeIp: $this->pinnedProbeIp,
                pinnedMailFrom: $this->pinnedMailFrom
            );

            $payload = $decision->toArray();
            Cache::put($sharedResultKey, $payload, 30);
            Cache::put($pendingKey, $payload, 300);
        } finally {
            $lock->release();
        }
    }

    public function failed(?Throwable $exception = null): void
    {
        // Bug #15: Ensure failed job writes a terminal fail-open state so UI stops polling
        $pendingKey = 'ev:pending_decision:' . $this->accountId . ':' . $this->emailVersion;
        $this->writeFailOpenDecision($pendingKey, NotEvaluatedReason::INFRASTRUCTURE_ERROR);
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
