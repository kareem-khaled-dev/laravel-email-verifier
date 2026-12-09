<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Events;

use THorizons\EmailVerifier\Data\VerificationDecision;

/**
 * Dispatched when PreSendVerificationListener encounters a non-blocking advisory,
 * challenge, or defer decision (e.g., CHALLENGE_PENDING_USER, DEFER_AND_NOTIFY_USER),
 * allowing the host application to surface in-app notices without silently dropping mail.
 */
final class EmailVerificationActionRequired
{
    public function __construct(
        public string $recipient,
        public VerificationDecision $decision
    ) {
    }
}
