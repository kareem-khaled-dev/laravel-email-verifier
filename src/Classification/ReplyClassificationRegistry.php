<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Classification;

use RuntimeException;
use THorizons\EmailVerifier\Contracts\ReplyClassifierInterface;
use THorizons\EmailVerifier\Data\ReplyClassification;

/**
 * Versioned, contract-tested SMTP & DSN reply classification registry (resolves R04, R29).
 * Shared by both Stage 3 probes and ESP webhook ingest. Unmatched replies default to UNKNOWN.
 */
final class ReplyClassificationRegistry implements ReplyClassifierInterface
{
    private string $version;

    /** @var array<int, array<string, mixed>> */
    private array $rules;

    /** @var array{evidence_class: string, polarity: string, confidence: string} */
    private array $default;

    public function __construct(string $registryJsonPath)
    {
        if (!is_file($registryJsonPath)) {
            throw new RuntimeException('Reply registry file not found: ' . $registryJsonPath);
        }

        $decoded = json_decode((string) file_get_contents($registryJsonPath), true);
        if (!is_array($decoded) || !isset($decoded['version'], $decoded['rules'], $decoded['default'])) {
            throw new RuntimeException('Invalid reply registry JSON structure.');
        }

        $this->version = (string) $decoded['version'];
        $this->rules = $decoded['rules'];
        $this->default = [
            'evidence_class' => (string) ($decoded['default']['evidence_class'] ?? 'UNKNOWN'),
            'polarity' => (string) ($decoded['default']['polarity'] ?? 'INCONCLUSIVE'),
            'confidence' => (string) ($decoded['default']['confidence'] ?? 'LOW'),
        ];
    }

    public function version(): string
    {
        return $this->version;
    }

    public function classify(
        string $providerFamily,
        ?int $basicCode,
        ?string $enhancedCode,
        ?string $rawText
    ): ReplyClassification {
        $text = $rawText ?? '';

        if ($basicCode === null && preg_match('/\b([245]\d{2})\b/', $text, $m) === 1) {
            $basicCode = (int) $m[1];
        }

        if (($enhancedCode === null || $enhancedCode === '') && preg_match('/\b([245]\.\d{1,3}\.\d{1,3})\b/', $text, $m) === 1) {
            $enhancedCode = $m[1];
        }

        foreach ($this->rules as $rule) {
            if (!$this->matchesProvider((string) ($rule['provider_family'] ?? '*'), $providerFamily)) {
                continue;
            }

            if ($rule['basic_code'] !== null && (int) $rule['basic_code'] !== $basicCode) {
                continue;
            }

            if ($rule['enhanced_code'] !== null && !$this->matchesEnhancedCode((string) $rule['enhanced_code'], $enhancedCode)) {
                continue;
            }

            if ($rule['pattern'] !== null && preg_match((string) $rule['pattern'], $text) !== 1) {
                continue;
            }

            return new ReplyClassification(
                ruleId: (string) $rule['id'],
                registryVersion: $this->version,
                evidenceClass: (string) $rule['evidence_class'],
                polarity: (string) $rule['polarity'],
                confidence: (string) $rule['confidence']
            );
        }

        return new ReplyClassification(
            ruleId: 'default_unknown',
            registryVersion: $this->version,
            evidenceClass: $this->default['evidence_class'],
            polarity: $this->default['polarity'],
            confidence: $this->default['confidence']
        );
    }

    private function matchesProvider(string $ruleProvider, string $actualProvider): bool
    {
        if ($ruleProvider === '*') {
            return true;
        }

        return strtolower($ruleProvider) === strtolower($actualProvider);
    }

    private function matchesEnhancedCode(string $ruleEnhanced, ?string $actualEnhanced): bool
    {
        if ($actualEnhanced === null || $actualEnhanced === '') {
            return false;
        }

        $options = explode('|', $ruleEnhanced);
        foreach ($options as $option) {
            if (str_ends_with($option, '.*')) {
                $prefix = substr($option, 0, -1);
                if (str_starts_with($actualEnhanced, $prefix)) {
                    return true;
                }
            } elseif ($actualEnhanced === $option) {
                return true;
            }
        }

        return false;
    }
}
