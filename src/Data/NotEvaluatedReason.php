<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class NotEvaluatedReason
{
    public const SYNC_DEADLINE_EXCEEDED = 'SYNC_DEADLINE_EXCEEDED';
    public const GATE_TIMEOUT_FAIL_OPEN = 'GATE_TIMEOUT_FAIL_OPEN';
    public const BREAKER_OPEN = 'BREAKER_OPEN';
    public const ZERO_SMTP_MODE = 'ZERO_SMTP_MODE';
    public const KILL_SWITCH_ACTIVE = 'KILL_SWITCH_ACTIVE';
    public const QUOTA_EXCEEDED = 'QUOTA_EXCEEDED';
    public const DNS_TRANSIENT_FAILURE = 'DNS_TRANSIENT_FAILURE';
    public const INFRASTRUCTURE_ERROR = 'INFRASTRUCTURE_ERROR';
}
