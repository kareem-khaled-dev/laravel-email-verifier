<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class ProbeResult
{
    public function __construct(
        public bool $connected,
        public ?int $smtpCode = null,
        public ?string $enhancedStatus = null,
        public ?string $rawReply = null,
        public ?string $probeIp = null,
        public ?string $mailFrom = null,
        public ?bool $isCatchAll = null,
        public ?bool $tlsUsed = null,
        public ?string $errorReason = null,
        public string $stageReached = 'RCPT'
    ) {
    }

    public function reachedRecipientStage(): bool
    {
        return $this->connected && $this->stageReached === 'RCPT';
    }
}
