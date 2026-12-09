<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Adapters\Esp;

use InvalidArgumentException;
use THorizons\EmailVerifier\Contracts\EspAdapterInterface;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;

/**
 * Plug-and-play signed generic JSON webhook adapter with HMAC-SHA256 verification,
 * timestamp replay protection, and configurable dot-notation field mapping (resolves R07).
 */
final class GenericWebhookAdapter implements EspAdapterInterface
{
    /** @var callable|null */
    private $suppressionRemover;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private array $config,
        ?callable $suppressionRemover = null
    ) {
        $this->suppressionRemover = $suppressionRemover;
    }

    public function name(): string
    {
        return 'generic';
    }

    public function verifySignature(string $rawBody, array $headers): bool
    {
        $secret = (string) ($this->config['webhook_secret'] ?? '');
        if ($secret === '') {
            return false;
        }

        $sigHeader = strtolower((string) ($this->config['webhook_signature_header'] ?? 'X-EV-Signature'));
        $tsHeader = strtolower((string) ($this->config['webhook_timestamp_header'] ?? 'X-EV-Timestamp'));
        $maxSkew = (int) ($this->config['webhook_max_skew_seconds'] ?? 300);

        $normalizedHeaders = [];
        foreach ($headers as $k => $v) {
            $normalizedHeaders[strtolower((string) $k)] = is_array($v) ? (string) ($v[0] ?? '') : (string) $v;
        }

        $providedSig = $normalizedHeaders[$sigHeader] ?? '';
        $timestampStr = $normalizedHeaders[$tsHeader] ?? '';

        if ($providedSig === '' || $timestampStr === '' || !ctype_digit($timestampStr)) {
            return false;
        }

        $timestamp = (int) $timestampStr;
        if (abs(time() - $timestamp) > $maxSkew) {
            return false;
        }

        $expected = hash_hmac('sha256', $timestampStr . '.' . $rawBody, $secret);
        $cleanProvided = str_starts_with($providedSig, 'sha256=')
            ? substr($providedSig, 7)
            : $providedSig;

        return hash_equals($expected, $cleanProvided);
    }

    public function parseEvent(string $rawBody, array $payload = []): NormalizedEspEvent
    {
        if (count($payload) === 0 && $rawBody !== '') {
            $decoded = json_decode($rawBody, true);
            if (!is_array($decoded)) {
                throw new InvalidArgumentException('Invalid JSON webhook payload.');
            }
            $payload = $decoded;
        }

        $map = (array) ($this->config['generic_field_map'] ?? []);

        $eventId = (string) $this->dotGet($payload, (string) ($map['event_id'] ?? 'event_id'), '');
        $eventType = strtolower((string) $this->dotGet($payload, (string) ($map['event_type'] ?? 'event_type'), ''));
        $recipient = (string) $this->dotGet($payload, (string) ($map['recipient'] ?? 'recipient'), '');
        $tsRaw = $this->dotGet($payload, (string) ($map['timestamp'] ?? 'timestamp'), time());
        $timestamp = is_numeric($tsRaw) ? (int) $tsRaw : (strtotime((string) $tsRaw) ?: time());

        if ($eventId === '' || $recipient === '' || $eventType === '') {
            throw new InvalidArgumentException('Webhook payload missing required event_id, event_type, or recipient.');
        }

        $smtpCodeRaw = $this->dotGet($payload, (string) ($map['smtp_code'] ?? 'smtp_code'), null);
        $smtpCode = is_numeric($smtpCodeRaw) ? (int) $smtpCodeRaw : null;
        $enhanced = $this->dotGet($payload, (string) ($map['enhanced_status'] ?? 'enhanced_status'), null);
        $diagnostic = $this->dotGet($payload, (string) ($map['diagnostic_code'] ?? 'diagnostic_code'), null);

        return new NormalizedEspEvent(
            espProvider: $this->name(),
            espEventId: $eventId,
            eventType: $eventType,
            recipient: $recipient,
            eventTimestamp: $timestamp,
            messageId: $this->nullableString($this->dotGet($payload, (string) ($map['message_id'] ?? 'message_id'), null)),
            assessmentId: $this->nullableString($this->dotGet($payload, (string) ($map['assessment_id'] ?? 'metadata.assessment_id'), null)),
            smtpCode: $smtpCode,
            enhancedStatus: $this->nullableString($enhanced),
            diagnosticCode: $this->nullableString($diagnostic),
            isEspSuppressed: (bool) $this->dotGet($payload, (string) ($map['is_esp_suppressed'] ?? 'is_esp_suppressed'), false),
            rawPayload: $payload
        );
    }

    public function removeFromSuppressionList(string $email): bool
    {
        if ($this->suppressionRemover !== null) {
            return (bool) ($this->suppressionRemover)($email);
        }
        return true;
    }

    /**
     * @param array<string, mixed> $array
     * @param mixed $default
     * @return mixed
     */
    private function dotGet(array $array, string $path, $default = null)
    {
        $segments = explode('.', $path);
        $current = $array;
        foreach ($segments as $segment) {
            if (!is_array($current) || !array_key_exists($segment, $current)) {
                return $default;
            }
            $current = $current[$segment];
        }
        return $current;
    }

    /**
     * @param mixed $value
     */
    private function nullableString($value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        return (string) $value;
    }
}
