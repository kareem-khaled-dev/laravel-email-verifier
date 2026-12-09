<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class NormalizedEspEvent
{
    public const TYPE_DELIVERED = 'delivered';
    public const TYPE_BOUNCE = 'bounce';
    public const TYPE_DROPPED = 'dropped';
    public const TYPE_DEFERRED = 'deferred';
    public const TYPE_COMPLAINT = 'complaint';

    /**
     * @param array<string, mixed> $rawPayload
     */
    public function __construct(
        public string $espProvider,
        public string $espEventId,
        public string $eventType,
        public string $recipient,
        public int $eventTimestamp,
        public ?string $messageId = null,
        public ?string $assessmentId = null,
        public ?int $smtpCode = null,
        public ?string $enhancedStatus = null,
        public ?string $diagnosticCode = null,
        public bool $isEspSuppressed = false,
        public array $rawPayload = []
    ) {
    }
}
