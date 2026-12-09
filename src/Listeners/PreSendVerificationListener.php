<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Listeners;

use Illuminate\Mail\Events\MessageSending;
use Illuminate\Support\Facades\Event;
use ReflectionClass;
use Throwable;
use THorizons\EmailVerifier\Attributes\VerificationWorkflow;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Events\EmailVerificationActionRequired;

/**
 * Pre-send mail gate hooked into Laravel's MessageSending event (R05, Bugs #2, #3, #12).
 * - Evaluates ALL recipients across To, Cc, and Bcc.
 * - Blocks ONLY explicit suppression actions (shouldBlockDelivery()); never silently drops
 *   CHALLENGE_* or DEFER_AND_NOTIFY_USER mail that has no retry queue (dispatches an event instead).
 * - Emits X-EV-Trace-Id ONLY for single-recipient messages (<= 64 chars, zero Bcc leakage).
 * - Fails open on any exception for transactional/critical workflows.
 */
final class PreSendVerificationListener
{
    public function __construct(
        private EmailVerifierInterface $verifier
    ) {
    }

    /**
     * Returning false from a MessageSending listener cancels sending in Laravel.
     */
    public function handle(MessageSending $event): ?bool
    {
        $workflow = $this->resolveWorkflow($event);

        try {
            $toAddresses = $event->message->getTo();
            $ccAddresses = $event->message->getCc();
            $bccAddresses = $event->message->getBcc();

            if (count($toAddresses) === 0 && count($ccAddresses) === 0 && count($bccAddresses) === 0) {
                return null;
            }

            $toTraces = [];
            $ccTraces = [];
            $bccTraces = [];

            $allowedTo = $this->filterRecipientGroup($toAddresses, $workflow, $toTraces);
            $allowedCc = $this->filterRecipientGroup($ccAddresses, $workflow, $ccTraces);
            $allowedBcc = $this->filterRecipientGroup($bccAddresses, $workflow, $bccTraces);

            // If all primary To recipients were suppressed (or no recipients remain at all), cancel send
            if (count($toAddresses) > 0 && count($allowedTo) === 0) {
                return false;
            }
            if (count($allowedTo) === 0 && count($allowedCc) === 0 && count($allowedBcc) === 0) {
                return false;
            }

            if (count($allowedTo) !== count($toAddresses)) {
                $event->message->to(...$allowedTo);
            }
            if (count($allowedCc) !== count($ccAddresses)) {
                $event->message->cc(...$allowedCc);
            }
            if (count($allowedBcc) !== count($bccAddresses)) {
                $event->message->bcc(...$allowedBcc);
            }

            // Bug #3: Emit X-EV-Trace-Id ONLY when there is a single non-Bcc recipient so we never
            // overflow ev_webhook_events.assessment_id varchar(64) or leak Bcc recipient IDs.
            $totalAllowed = count($allowedTo) + count($allowedCc) + count($allowedBcc);
            $headers = $event->message->getHeaders();
            if ($totalAllowed === 1 && count($allowedTo) === 1 && count($toTraces) === 1 && !$headers->has('X-EV-Trace-Id')) {
                $headers->addTextHeader('X-EV-Trace-Id', $toTraces[0]);
            }

            return null;
        } catch (Throwable $e) {
            $failOpen = (bool) config("email-verifier.workflows.{$workflow}.fail_open", true);
            return $failOpen ? null : false;
        }
    }

    /**
     * @param array<int, object> $addresses
     * @param string[] $allowedTraces
     * @return array<int, object>
     */
    private function filterRecipientGroup(array $addresses, string $workflow, array &$allowedTraces): array
    {
        $allowed = [];
        foreach ($addresses as $addr) {
            $email = $addr->getAddress();
            $decision = $this->verifier->evaluateAsync($email, $workflow);

            if ($decision->shouldBlockDelivery()) {
                continue;
            }

            // Bug #2: Non-blocking challenge/defer lets mail send while notifying the app via event
            if (!$decision->shouldAllowSend() && class_exists(Event::class)) {
                try {
                    Event::dispatch(new EmailVerificationActionRequired($email, $decision));
                } catch (Throwable $ignored) {
                    // Do not break mail delivery if facade root is unbound in unit tests
                }
            }

            $allowed[] = $addr;
            $allowedTraces[] = $decision->assessmentId;
        }
        return $allowed;
    }

    private function resolveWorkflow(MessageSending $event): string
    {
        $headers = $event->message->getHeaders();
        if ($headers->has('X-EV-Workflow')) {
            $headerVal = trim((string) $headers->get('X-EV-Workflow')->getBodyAsString());
            if (in_array($headerVal, WorkflowClass::all(), true)) {
                return $headerVal;
            }
        }

        foreach ($event->data as $value) {
            if (!is_object($value)) {
                continue;
            }
            $ref = new ReflectionClass($value);
            $attrs = $ref->getAttributes(VerificationWorkflow::class);
            if (count($attrs) > 0) {
                /** @var VerificationWorkflow $instance */
                $instance = $attrs[0]->newInstance();
                if (in_array($instance->workflow, WorkflowClass::all(), true)) {
                    return $instance->workflow;
                }
            }
        }

        return WorkflowClass::TRANSACTIONAL_STD;
    }
}
