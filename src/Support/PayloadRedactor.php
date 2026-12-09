<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Support;

/**
 * Recursively redacts recipient email addresses from structured PHP arrays
 * BEFORE JSON encoding so Unicode characters (e.g., josé@), slashes (a/b@),
 * and nested strings are reliably scrubbed (resolves Bug #8).
 */
final class PayloadRedactor
{
    /** @var string[] */
    private const RECIPIENT_FIELD_NAMES = [
        'recipient',
        'email',
        'email_address',
        'to',
        'final_recipient',
        'original_recipient',
        'rcpt',
    ];

    /**
     * @param array<string|int, mixed> $payload
     * @return array<string|int, mixed>
     */
    public static function redact(array $payload, string $recipient, ?string $asciiRecipient = null): array
    {
        $targets = [];
        $trimmed = trim($recipient);
        if ($trimmed !== '') {
            $targets[] = $trimmed;
        }
        if ($asciiRecipient !== null && trim($asciiRecipient) !== '' && strcasecmp($asciiRecipient, $trimmed) !== 0) {
            $targets[] = trim($asciiRecipient);
        }

        return self::walkArray($payload, $targets);
    }

    /**
     * @param array<string|int, mixed> $data
     * @param string[] $targets
     * @return array<string|int, mixed>
     */
    private static function walkArray(array $data, array $targets): array
    {
        $out = [];
        foreach ($data as $key => $value) {
            $keyLower = is_string($key) ? strtolower($key) : '';

            if (is_string($value)) {
                if (in_array($keyLower, self::RECIPIENT_FIELD_NAMES, true)) {
                    $out[$key] = '[REDACTED]';
                } else {
                    $out[$key] = self::scrubString($value, $targets);
                }
            } elseif (is_array($value)) {
                $out[$key] = self::walkArray($value, $targets);
            } else {
                $out[$key] = $value;
            }
        }
        return $out;
    }

    /**
     * @param string[] $targets
     */
    private static function scrubString(string $text, array $targets): string
    {
        $result = $text;
        foreach ($targets as $target) {
            if ($target === '') {
                continue;
            }
            $pattern = '/' . preg_quote($target, '/') . '/iu';
            $replaced = @preg_replace($pattern, '[REDACTED]', $result);
            if (is_string($replaced)) {
                $result = $replaced;
            } else {
                $result = str_ireplace($target, '[REDACTED]', $result);
            }
        }
        return $result;
    }
}
