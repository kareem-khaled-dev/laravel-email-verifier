<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Adapters\Esp;

use InvalidArgumentException;
use THorizons\EmailVerifier\Contracts\EspAdapterInterface;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;

/**
 * SMTP Delivery Status Notification (RFC 3464) & raw MTA bounce adapter.
 * Supports self-hosted SMTP relays (Postfix, Exim, Haraka) posting raw DSNs
 * or JSON-wrapped DSN payloads to the ingest webhook (resolves R04, R07).
 */
final class SmtpDsnAdapter implements EspAdapterInterface
{
    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private array $config
    ) {
    }

    public function name(): string
    {
        return 'smtp';
    }

    public function verifySignature(string $rawBody, array $headers): bool
    {
        $generic = new GenericWebhookAdapter($this->config);
        return $generic->verifySignature($rawBody, $headers);
    }

    public function parseEvent(string $rawBody, array $payload = []): NormalizedEspEvent
    {
        $dsnText = $rawBody;
        if (isset($payload['raw_dsn']) && is_string($payload['raw_dsn'])) {
            $dsnText = $payload['raw_dsn'];
        }

        $recipient = $this->extractHeader($dsnText, 'Final-Recipient')
            ?? $this->extractHeader($dsnText, 'Original-Recipient');
        if ($recipient !== null && str_contains($recipient, ';')) {
            $recipient = trim(explode(';', $recipient, 2)[1]);
        }
        $recipient = $recipient !== null ? trim($recipient, " \t\r\n<>") : (string) ($payload['recipient'] ?? '');

        if ($recipient === '') {
            throw new InvalidArgumentException('SMTP DSN missing Final-Recipient.');
        }

        $action = strtolower((string) ($this->extractHeader($dsnText, 'Action') ?? ($payload['action'] ?? 'failed')));
        $status = $this->extractHeader($dsnText, 'Status');
        $diagnostic = $this->extractHeader($dsnText, 'Diagnostic-Code') ?? ($payload['diagnostic_code'] ?? null);
        if (is_string($diagnostic) && str_contains($diagnostic, ';')) {
            $diagnostic = trim(explode(';', $diagnostic, 2)[1]);
        }

        $messageId = $this->extractHeader($dsnText, 'Original-Message-ID')
            ?? $this->extractHeader($dsnText, 'Message-ID')
            ?? (isset($payload['message_id']) ? (string) $payload['message_id'] : null);

        $assessmentId = $this->extractHeader($dsnText, 'X-EV-Trace-Id')
            ?? (isset($payload['assessment_id']) ? (string) $payload['assessment_id'] : null);

        $dateStr = $this->extractHeader($dsnText, 'Arrival-Date') ?? $this->extractHeader($dsnText, 'Date');
        $hasHeaderDate = $dateStr !== null && trim($dateStr) !== '';
        $timestamp = $hasHeaderDate ? (strtotime((string) $dateStr) ?: time()) : time();

        $smtpCode = null;
        if (is_string($diagnostic) && preg_match('/\b([245]\d{2})\b/', $diagnostic, $m) === 1) {
            $smtpCode = (int) $m[1];
        }

        $eventType = match ($action) {
            'delivered' => NormalizedEspEvent::TYPE_DELIVERED,
            'delayed' => NormalizedEspEvent::TYPE_DEFERRED,
            default => NormalizedEspEvent::TYPE_BOUNCE,
        };

        // Bug #16: Never include synthetic time() in fallback event_id hash so retried
        // date-less DSNs produce the identical idempotency key.
        $stableDatePart = $hasHeaderDate ? (string) $timestamp : '';
        $eventId = isset($payload['event_id']) && is_string($payload['event_id']) && $payload['event_id'] !== ''
            ? $payload['event_id']
            : 'dsn_' . hash('sha256', strtolower($recipient) . '|' . ($messageId ?? '') . '|' . ($assessmentId ?? '') . '|' . ($status ?? '') . '|' . (is_string($diagnostic) ? $diagnostic : '') . '|' . $stableDatePart);

        return new NormalizedEspEvent(
            espProvider: $this->name(),
            espEventId: $eventId,
            eventType: $eventType,
            recipient: $recipient,
            eventTimestamp: $timestamp,
            messageId: $messageId !== null ? trim($messageId, " \t\r\n<>") : null,
            assessmentId: $assessmentId !== null ? trim($assessmentId) : null,
            smtpCode: $smtpCode,
            enhancedStatus: $status !== null ? trim($status) : null,
            diagnosticCode: is_string($diagnostic) ? trim($diagnostic) : null,
            isEspSuppressed: false,
            rawPayload: count($payload) > 0 ? $payload : ['raw_dsn' => $dsnText]
        );
    }

    public function removeFromSuppressionList(string $email): bool
    {
        // Self-hosted SMTP relays do not maintain an external SaaS suppression list.
        return true;
    }

    private function extractHeader(string $text, string $headerName): ?string
    {
        $pattern = '/^' . preg_quote($headerName, '/') . ':\s*(.+(?:\r?\n[ \t]+.+)*)$/im';
        if (preg_match($pattern, $text, $m) === 1) {
            return trim(preg_replace('/\r?\n[ \t]+/', ' ', $m[1]) ?? $m[1]);
        }
        return null;
    }
}
