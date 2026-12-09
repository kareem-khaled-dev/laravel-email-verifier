<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class EvidenceRecordData
{
    public function __construct(
        public string $stage,
        public string $independenceGroup,
        public string $evidenceClass,
        public string $polarity,
        public string $confidence = 'MEDIUM',
        public ?int $rawCode = null,
        public ?string $enhancedStatus = null,
        public ?string $rawExcerpt = null,
        public ?string $probeIp = null,
        public ?string $providerFamily = null,
        public bool $isVoided = false,
        public bool $isSuspectStorm = false,
        public ?int $observedAtTimestamp = null,
        public ?int $ttlSeconds = null
    ) {
        if ($this->observedAtTimestamp === null) {
            $this->observedAtTimestamp = time();
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'stage' => $this->stage,
            'independence_group' => $this->independenceGroup,
            'evidence_class' => $this->evidenceClass,
            'polarity' => $this->polarity,
            'confidence' => $this->confidence,
            'raw_code' => $this->rawCode,
            'enhanced_status' => $this->enhancedStatus,
            'raw_excerpt' => $this->rawExcerpt,
            'probe_ip' => $this->probeIp,
            'provider_family' => $this->providerFamily,
            'is_voided' => $this->isVoided,
            'is_suspect_storm' => $this->isSuspectStorm,
            'observed_at' => $this->observedAtTimestamp,
            'ttl_seconds' => $this->ttlSeconds,
        ];
    }
}
