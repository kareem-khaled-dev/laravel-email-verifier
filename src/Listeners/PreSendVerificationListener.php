<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Listeners;

use Illuminate\Mail\Events\MessageSending;
use ReflectionClass;
use Throwable;
use THorizons\EmailVerifier\Attributes\VerificationWorkflow;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;
use THorizons\EmailVerifier\Data\WorkflowClass;

/**
 * Pre-send mail gate hooked into Laravel's MessageSending event (resolves R05 & Bug #12).
 * - Resolves workflow from X-EV-Workflow header OR any object in $event->data carrying #[VerificationWorkflow].
 * - Evaluates ALL recipients across To, Cc, and Bcc (never only the first recipient).
 * - Removes suppressed Cc/Bcc or partial To recipients; cancels sending if no To recipients remain.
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

            $traceIds = [];
            $allowedTo = $this->filterRecipientGroup($toAddresses, $workflow, $traceIds);
            $allowedCc = $this->filterRecipientGroup($ccAddresses, $workflow, $traceIds);
            $allowedBcc = $this->filterRecipientGroup($bccAddresses, $workflow, $traceIds);

            $headers = $event->message->getHeaders();
            if (count($traceIds) > 0 && !$headers->has('X-EV-Trace-Id')) {
                $headers->addTextHeader('X-EV-Trace-Id', implode(',', $traceIds));
            }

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

            return null;
        } catch (Throwable $e) {
            $failOpen = (bool) config("email-verifier.workflows.{$workflow}.fail_open", true);
            return $failOpen ? null : false;
        }
    }

    /**
     * @param array<int, object> $addresses
     * @param string[] $traceIds
     * @return array<int, object>
     */
    private function filterRecipientGroup(array $addresses, string $workflow, array &$traceIds): array
    {
        $allowed = [];
        foreach ($addresses as $addr) {
            $email = $addr->getAddress();
            $decision = $this->verifier->evaluateAsync($email, $workflow);
            $traceIds[] = $decision->assessmentId;

            if ($decision->shouldAllowSend()) {
                $allowed[] = $addr;
            }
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

        // Scan $event->data for Mailable, Notification, or any object carrying #[VerificationWorkflow]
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
