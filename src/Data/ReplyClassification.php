<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class ReplyClassification
{
    public function __construct(
        public string $ruleId,
        public string $registryVersion,
        public string $evidenceClass,
        public string $polarity,
        public string $confidence
    ) {
    }

    public function isNonexistent(): bool
    {
        return in_array($this->evidenceClass, [
            'MAILBOX_NONEXISTENT',
            'MAILBOX_NONEXISTENT_DBEB',
            'MAILBOX_NONEXISTENT_WEAK',
        ], true);
    }

    public function isPolicyRejection(): bool
    {
        return $this->evidenceClass === 'POLICY_REJECTION';
    }

    public function isImpaired(): bool
    {
        return in_array($this->evidenceClass, ['MAILBOX_DISABLED', 'MAILBOX_FULL'], true);
    }

    public function isTransient(): bool
    {
        return $this->evidenceClass === 'TRANSIENT_OR_GREYLIST';
    }
}
