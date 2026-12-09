<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Webhook;

use Throwable;
use THorizons\EmailVerifier\Classification\DomainStormDetector;
use THorizons\EmailVerifier\Classification\ProviderFingerprinter;
use THorizons\EmailVerifier\Contracts\ReplyClassifierInterface;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Data\EvidenceRecordData;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;
use THorizons\EmailVerifier\Policy\SuppressionManager;
use THorizons\EmailVerifier\Support\EmailCanonicalizer;

/**
 * Authenticated, idempotent, event-time ordered webhook/DSN ingestor (resolves R03, R04, R07).
 * - Deduplicates strictly on (esp_provider, esp_event_id).
 * - Excludes ESP-side 'dropped' / suppressed events from ground-truth calibration labels.
 * - Classifies raw remote-MTA diagnostic strings through the shared ReplyClassificationRegistry.
 * - Handles delivered-after-bounce and late async DSNs via event timestamps.
 */
final class WebhookIngestor
{
    public function __construct(
        private VerificationStoreInterface $store,
        private EmailCanonicalizer $canonicalizer,
        private ReplyClassifierInterface $classifier,
        private ProviderFingerprinter $fingerprinter,
        private DomainStormDetector $stormDetector,
        private SuppressionManager $suppressionManager
    ) {
    }

    /**
     * @return array{accepted: bool, status: string, storm_triggered: bool, suppressed: bool}
     */
    public function ingest(NormalizedEspEvent $event): array
    {
        if ($this->store->hasWebhookEvent($event->espProvider, $event->espEventId)) {
            return ['accepted' => false, 'status' => 'duplicate_ignored', 'storm_triggered' => false, 'suppressed' => false];
        }

        $canonical = $this->canonicalizer->canonicalize($event->recipient);
        if ($canonical === null) {
            $this->store->recordWebhookEvent($event, null, 'dlq', 'Unparseable recipient address');
            return ['accepted' => false, 'status' => 'dlq', 'storm_triggered' => false, 'suppressed' => false];
        }

        try {
            // R03: Exclude ESP-side dropped/suppressed events from calibration/ground truth
            if ($event->eventType === NormalizedEspEvent::TYPE_DROPPED || $event->isEspSuppressed) {
                $this->store->recordWebhookEvent($event, $canonical->exactKey, 'ignored_esp_suppression');
                return ['accepted' => true, 'status' => 'ignored_esp_suppression', 'storm_triggered' => false, 'suppressed' => false];
            }

            $memory = $this->store->findMemoryByExactKeys($canonical->exactLookupKeys)
                ?? new MailboxMemoryState(
                    exactKey: $canonical->exactKey,
                    normalizedKey: $canonical->normalizedKey,
                    domain: $canonical->domainAscii
                );

            $bucketHour = $event->eventTimestamp - ($event->eventTimestamp % 3600);
            $providerFamily = $this->fingerprinter->fingerprint($canonical->domainAscii);

            if ($event->eventType === NormalizedEspEvent::TYPE_DELIVERED) {
                $this->store->incrementDomainMetric($canonical->domainAscii, $bucketHour, 'sent_count', 1);
                $this->store->incrementDomainMetric($canonical->domainAscii, $bucketHour, 'delivered_count', 1);

                $this->suppressionManager->applyDeliveredObservation($memory, $event->eventTimestamp);
                $this->store->saveMemory($memory);

                $this->store->recordEvidence(
                    $event->assessmentId,
                    $canonical->exactKey,
                    $canonical->normalizedKey,
                    $canonical->domainAscii,
                    new EvidenceRecordData(
                        stage: 'WEBHOOK_DELIVERY',
                        independenceGroup: 'EMPIRICAL_DELIVERY_HISTORY',
                        evidenceClass: 'REMOTE_MTA_DELIVERED',
                        polarity: 'POSITIVE',
                        confidence: 'HIGH',
                        rawCode: 250,
                        providerFamily: $providerFamily,
                        observedAtTimestamp: $event->eventTimestamp,
                        ttlSeconds: 30 * 86400
                    )
                );

                $this->store->recordWebhookEvent($event, $canonical->exactKey, 'processed');
                return ['accepted' => true, 'status' => 'processed', 'storm_triggered' => false, 'suppressed' => false];
            }

            if ($event->eventType === NormalizedEspEvent::TYPE_BOUNCE) {
                $this->store->incrementDomainMetric($canonical->domainAscii, $bucketHour, 'sent_count', 1);

                $classification = $this->classifier->classify(
                    $providerFamily,
                    $event->smtpCode,
                    $event->enhancedStatus,
                    $event->diagnosticCode
                );

                $stormTriggered = false;
                $suppressed = false;

                if ($classification->isNonexistent()) {
                    // Out-of-order check: ignore bounce if a remote MTA already delivered AFTER this bounce timestamp
                    if ($memory->lastDeliveredAt !== null && $memory->lastDeliveredAt > $event->eventTimestamp) {
                        $this->store->recordWebhookEvent($event, $canonical->exactKey, 'ignored_out_of_order');
                        return ['accepted' => true, 'status' => 'ignored_out_of_order', 'storm_triggered' => false, 'suppressed' => false];
                    }

                    $wasRecentlyDelivered = $memory->lastDeliveredAt !== null
                        && ($event->eventTimestamp - $memory->lastDeliveredAt) <= (30 * 86400);

                    $stormTriggered = $this->stormDetector->recordNonexistenceAndCheckStorm(
                        $canonical->domainAscii,
                        $wasRecentlyDelivered,
                        $event->eventTimestamp
                    );

                    $suppressed = $this->suppressionManager->applyNonexistenceObservation(
                        $memory,
                        'esp_bounce:' . $event->espProvider,
                        $event->eventTimestamp,
                        $stormTriggered
                    );
                    $this->store->saveMemory($memory);
                } elseif ($classification->isImpaired()) {
                    $suppressed = $this->suppressionManager->applyImpairedObservation($memory, $event->eventTimestamp);
                    $this->store->saveMemory($memory);
                } elseif ($classification->isPolicyRejection()) {
                    $this->store->incrementDomainMetric($canonical->domainAscii, $bucketHour, 'policy_reject_count', 1);
                }

                $this->store->recordEvidence(
                    $event->assessmentId,
                    $canonical->exactKey,
                    $canonical->normalizedKey,
                    $canonical->domainAscii,
                    new EvidenceRecordData(
                        stage: 'WEBHOOK_BOUNCE',
                        independenceGroup: 'EMPIRICAL_DELIVERY_HISTORY',
                        evidenceClass: $classification->evidenceClass,
                        polarity: $classification->polarity,
                        confidence: $classification->confidence,
                        rawCode: $event->smtpCode,
                        enhancedStatus: $event->enhancedStatus,
                        rawExcerpt: $event->diagnosticCode,
                        providerFamily: $providerFamily,
                        isSuspectStorm: $stormTriggered,
                        observedAtTimestamp: $event->eventTimestamp,
                        ttlSeconds: 90 * 86400
                    )
                );

                $this->store->recordWebhookEvent($event, $canonical->exactKey, 'processed');
                return [
                    'accepted' => true,
                    'status' => $stormTriggered ? 'processed_storm_suspect' : 'processed',
                    'storm_triggered' => $stormTriggered,
                    'suppressed' => $suppressed,
                ];
            }

            $this->store->recordWebhookEvent($event, $canonical->exactKey, 'processed_other');
            return ['accepted' => true, 'status' => 'processed_other', 'storm_triggered' => false, 'suppressed' => false];
        } catch (Throwable $e) {
            $this->store->recordWebhookEvent($event, $canonical->exactKey, 'dlq', $e->getMessage());
            return ['accepted' => false, 'status' => 'dlq', 'storm_triggered' => false, 'suppressed' => false];
        }
    }
}
