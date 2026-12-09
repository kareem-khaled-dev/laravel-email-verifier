<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Policy;

use THorizons\EmailVerifier\Data\ExistenceState;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\WorkflowClass;

/**
 * Multi-action, cost-sensitive workflow policy engine with non-linear bounce
 * cost scaling, exploration holdout propensity logging, and workflow risk-tag
 * enforcement (resolves R03, R05, R15, R16, R19, R27).
 */
final class WorkflowPolicyEngine
{
    /**
     * @param array<string, mixed> $config Full package config array.
     */
    public function __construct(
        private array $config
    ) {
    }

    /**
     * @param string[] $riskTags
     * @param array<string, mixed> $context
     * @return array{action: string, propensity: float, is_holdout: bool, mailer: ?string, rationale: string}
     */
    public function decide(
        string $workflow,
        string $existenceState,
        ?string $subReason,
        array $riskTags,
        array $context = []
    ): array {
        $wf = (array) ($this->config['workflows'][$workflow] ?? $this->config['workflows'][WorkflowClass::TRANSACTIONAL_STD] ?? []);
        $mailer = isset($wf['mailer']) && is_string($wf['mailer']) ? $wf['mailer'] : null;

        // 1. Critical security mail protection (R05, R19)
        if ($workflow === WorkflowClass::CRITICAL_SECURITY) {
            if (in_array('typosquat', $riskTags, true)) {
                return [
                    'action' => PolicyAction::REQUIRE_2FA_FOR_RECOVERY,
                    'propensity' => 1.0,
                    'is_holdout' => false,
                    'mailer' => $mailer,
                    'rationale' => 'Typosquat catch-all domain blocked from receiving password recovery tokens without 2FA.',
                ];
            }

            if ($existenceState === ExistenceState::CONFIRMED_NONEXISTENT) {
                $isHardDeterministic = in_array($subReason, [
                    'INVALID_RFC_SYNTAX',
                    'AUTHORITATIVE_NXDOMAIN',
                    'RFC7505_NULL_MX',
                    'MX_RESOLVES_TO_PRIVATE_OR_LOOPBACK_IP',
                    'CRITICAL_MULTI_BOUNCE_CONFIRMED',
                ], true);

                if ($isHardDeterministic) {
                    return [
                        'action' => PolicyAction::SUPPRESS_HARD,
                        'propensity' => 0.0,
                        'is_holdout' => false,
                        'mailer' => $mailer,
                        'rationale' => 'Critical security mail suppressed only on deterministic syntax/DNS or multi-bounce invariant.',
                    ];
                }
            }

            if ($existenceState === ExistenceState::UNDELIVERABLE_BY_SENDER) {
                return [
                    'action' => PolicyAction::SUPPRESS_HARD,
                    'propensity' => 0.0,
                    'is_holdout' => false,
                    'mailer' => $mailer,
                    'rationale' => 'Sender/ESP cannot transmit to this address.',
                ];
            }

            return [
                'action' => PolicyAction::ALLOW_SEND,
                'propensity' => 1.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => 'Critical security workflow fails open and ignores uncorroborated probe states.',
            ];
        }

        // 2. Sender incompatibility is always hard-blocked with ops/user signal
        if ($existenceState === ExistenceState::UNDELIVERABLE_BY_SENDER) {
            return [
                'action' => PolicyAction::SUPPRESS_HARD,
                'propensity' => 0.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => 'Address is incompatible with sender/ESP configuration (' . ($subReason ?? 'unknown') . ').',
            ];
        }

        // 3. Confirmed nonexistent hard suppression (never subject to exploration holdout on syntax/DNS)
        if ($existenceState === ExistenceState::CONFIRMED_NONEXISTENT) {
            return [
                'action' => PolicyAction::SUPPRESS_HARD,
                'propensity' => 0.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => 'Confirmed nonexistent (' . ($subReason ?? 'corroborated') . ').',
            ];
        }

        // 4. Risk-tag specific rules (typosquat, trap_risk, disposable, role)
        $riskPolicy = (array) ($wf['risk_tags'] ?? []);
        if (in_array('typosquat', $riskTags, true)) {
            $tpAction = (string) ($riskPolicy['typosquat'] ?? 'challenge_highlighted_confirm');
            if ($tpAction === 'suppress') {
                return [
                    'action' => PolicyAction::SUPPRESS_HARD,
                    'propensity' => 0.0,
                    'is_holdout' => false,
                    'mailer' => $mailer,
                    'rationale' => 'Typosquat domain suppressed by workflow policy.',
                ];
            }
            if ($tpAction === 'challenge_highlighted_confirm') {
                return [
                    'action' => PolicyAction::CHALLENGE_TYPOSQUAT,
                    'propensity' => 1.0,
                    'is_holdout' => false,
                    'mailer' => $mailer,
                    'rationale' => 'Known typosquat MX domain requires highlighted user confirmation.',
                ];
            }
        }

        if (in_array('trap_risk', $riskTags, true) && ($riskPolicy['trap_risk'] ?? 'allow_tagged') === 'require_re_opt_in') {
            return [
                'action' => PolicyAction::REQUIRE_RE_OPT_IN,
                'propensity' => 0.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => 'Previously bounced or stale address poses recycled spam-trap risk; requires double opt-in.',
            ];
        }

        if (in_array('disposable', $riskTags, true)) {
            $dispPolicy = (string) ($riskPolicy['disposable'] ?? 'allow_tagged');
            if ($dispPolicy === 'suppress' || $dispPolicy === 'block') {
                return $this->applyHoldoutOrSuppress(
                    PolicyAction::SUPPRESS_HARD,
                    'Disposable domain blocked by workflow policy.',
                    $mailer,
                    $context
                );
            }
            if ($dispPolicy === 'challenge') {
                return [
                    'action' => PolicyAction::CHALLENGE_PENDING_USER,
                    'propensity' => 1.0,
                    'is_holdout' => false,
                    'mailer' => $mailer,
                    'rationale' => 'Disposable domain challenged per workflow config.',
                ];
            }
        }

        if (in_array('role', $riskTags, true) && ($riskPolicy['role'] ?? 'allow_tagged') === 'suppress') {
            return $this->applyHoldoutOrSuppress(
                PolicyAction::SUPPRESS_TEMPORARY,
                'Role address suppressed by bulk workflow policy.',
                $mailer,
                $context
            );
        }

        // 5. Typo detected during sync check (advisory challenge, never hard block)
        if ($subReason === 'TYPO_DETECTED' && $workflow === WorkflowClass::ACCOUNT_SIGNUP) {
            return [
                'action' => PolicyAction::CHALLENGE_TYPO,
                'propensity' => 1.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => 'Likely domain typo detected; prompting user to confirm or correct.',
            ];
        }

        // 6. Single uncorroborated probe negative at signup -> CHALLENGE, never silent suppress (R01)
        if ($subReason === 'SINGLE_NEGATIVE_OBSERVATION' && $workflow === WorkflowClass::ACCOUNT_SIGNUP) {
            return [
                'action' => PolicyAction::CHALLENGE_PENDING_USER,
                'propensity' => 1.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => 'Single nonexistence reply requires corroboration; prompting user on pending screen.',
            ];
        }

        // 7. Deliverability impaired (5.2.1 disabled / 5.2.2 full)
        if ($existenceState === ExistenceState::DELIVERABILITY_IMPAIRED) {
            $action = $workflow === WorkflowClass::MARKETING_BULK
                ? PolicyAction::SUPPRESS_TEMPORARY
                : PolicyAction::DEFER_AND_NOTIFY_USER;
            return [
                'action' => $action,
                'propensity' => $action === PolicyAction::SUPPRESS_TEMPORARY ? 0.0 : 1.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => 'Mailbox is disabled or full (5.2.x); notify user in-app rather than labeling nonexistent.',
            ];
        }

        // 8. NOT_EVALUATED -> distinguish intentional Zero-SMTP from verifier outages (R05, R18, R27)
        if ($existenceState === ExistenceState::NOT_EVALUATED) {
            $notEvalReason = isset($context['not_evaluated_reason']) ? (string) $context['not_evaluated_reason'] : null;
            $failOpen = (bool) ($wf['fail_open'] ?? true);
            $isSyncMode = (bool) ($context['is_sync'] ?? false);

            // Intentional Zero-SMTP mode after passing syntax, DNS, memory, and risk-tag checks
            // is normal operation (especially for marketing_bulk), NOT a verifier outage.
            if ($notEvalReason === \THorizons\EmailVerifier\Data\NotEvaluatedReason::ZERO_SMTP_MODE) {
                return [
                    'action' => PolicyAction::ALLOW_SEND,
                    'propensity' => 1.0,
                    'is_holdout' => false,
                    'mailer' => $mailer,
                    'rationale' => 'Zero-SMTP mode passed syntax, DNS, suppression memory, and risk-tag checks.',
                ];
            }

            if ($isSyncMode && $failOpen) {
                return [
                    'action' => PolicyAction::PROCEED_TO_ASYNC,
                    'propensity' => 1.0,
                    'is_holdout' => false,
                    'mailer' => $mailer,
                    'rationale' => 'Sync evaluation skipped or timed out; handing off to async gate.',
                ];
            }
            return [
                'action' => $failOpen ? PolicyAction::ALLOW_SEND : PolicyAction::DEFER_AND_NOTIFY_USER,
                'propensity' => $failOpen ? 1.0 : 0.0,
                'is_holdout' => false,
                'mailer' => $mailer,
                'rationale' => $failOpen
                    ? 'Verifier not evaluated; failing open per workflow policy.'
                    : 'Non-urgent bulk workflow defers when verifier is unavailable.',
            ];
        }

        // 9. UNCERTAIN -> Multi-action non-linear cost check + optional verification mailer routing (R09, R16)
        if ($existenceState === ExistenceState::UNCERTAIN) {
            $uncertainMailer = $wf['uncertain_routing']['mailer'] ?? $mailer;
            $estimatedProb = isset($context['estimated_nonexistence_prob']) ? (float) $context['estimated_nonexistence_prob'] : null;
            $rollingBounceRate = (float) ($context['rolling_bounce_rate'] ?? 0.0);

            if ($estimatedProb !== null) {
                $action = $this->chooseCostOptimalAction($wf, $estimatedProb, $rollingBounceRate);
                if ($action === PolicyAction::SUPPRESS_TEMPORARY) {
                    return $this->applyHoldoutOrSuppress(
                        $action,
                        'Expected bounce loss exceeds false-rejection cost at current rolling pool bounce rate.',
                        is_string($uncertainMailer) ? $uncertainMailer : null,
                        $context
                    );
                }
                return [
                    'action' => $action,
                    'propensity' => 1.0,
                    'is_holdout' => false,
                    'mailer' => is_string($uncertainMailer) ? $uncertainMailer : null,
                    'rationale' => 'Multi-action cost-optimal decision under calibrated uncertainty.',
                ];
            }

            if ($workflow === WorkflowClass::MARKETING_BULK) {
                return $this->applyHoldoutOrSuppress(
                    PolicyAction::SUPPRESS_TEMPORARY,
                    'Bulk workflow soft-suppresses uncertain addresses unless verified or in exploration holdout.',
                    is_string($uncertainMailer) ? $uncertainMailer : null,
                    $context
                );
            }

            return [
                'action' => PolicyAction::ALLOW_SEND,
                'propensity' => 1.0,
                'is_holdout' => false,
                'mailer' => is_string($uncertainMailer) ? $uncertainMailer : null,
                'rationale' => 'Irreducible uncertainty (' . ($subReason ?? 'ambiguous') . '); workflow favors avoiding false rejection.',
            ];
        }

        // 10. CONFIRMED_EXISTENT / PROBABLE_EXISTENT
        return [
            'action' => PolicyAction::ALLOW_SEND,
            'propensity' => 1.0,
            'is_holdout' => false,
            'mailer' => $mailer,
            'rationale' => 'Mailbox existence supported by available evidence.',
        ];
    }

    /**
     * Multi-action expected-loss minimization with non-linear bounce cost C_FN(r) (resolves R16).
     *
     * @param array<string, mixed> $wf
     */
    public function chooseCostOptimalAction(array $wf, float $pNonexistent, float $rollingBounceRate): string
    {
        $costs = (array) ($wf['costs'] ?? []);
        $cFp = (float) ($costs['c_fp'] ?? 25.0);
        $cFnBase = (float) ($costs['c_fn_base'] ?? 0.50);
        $cChallenge = (float) ($costs['c_challenge'] ?? 2.0);
        $budget = max(0.001, (float) ($costs['pool_bounce_budget_rate'] ?? 0.02));

        // Non-linear penalty as rolling bounce rate approaches pool budget
        $utilization = $rollingBounceRate / $budget;
        $cFnEffective = $cFnBase * (1.0 + (4.0 * pow(max(0.0, $utilization), 2)));

        // Hard bounce budget guard
        if ($rollingBounceRate >= $budget && $pNonexistent >= 0.30) {
            return PolicyAction::SUPPRESS_TEMPORARY;
        }

        $pValid = 1.0 - $pNonexistent;
        $lossAllow = $pNonexistent * $cFnEffective;
        $lossSuppress = $pValid * $cFp;
        $lossChallenge = ($pValid * $cChallenge) + ($pNonexistent * ($cFnEffective * 0.25));

        if ($lossSuppress <= $lossAllow && $lossSuppress <= $lossChallenge) {
            return PolicyAction::SUPPRESS_TEMPORARY;
        }
        if ($lossChallenge < $lossAllow) {
            return PolicyAction::CHALLENGE_PENDING_USER;
        }
        return PolicyAction::ALLOW_SEND;
    }

    /**
     * Applies randomized exploration holdout on soft suppressions to counter
     * selective-labels bias, logging exact propensity (resolves R03).
     *
     * @param array<string, mixed> $context
     * @return array{action: string, propensity: float, is_holdout: bool, mailer: ?string, rationale: string}
     */
    private function applyHoldoutOrSuppress(
        string $suppressAction,
        string $rationale,
        ?string $mailer,
        array $context
    ): array {
        $holdoutRate = max(0.0, min(0.25, (float) ($this->config['calibration']['exploration_holdout_rate'] ?? 0.02)));
        $roll = isset($context['holdout_roll']) ? (float) $context['holdout_roll'] : (mt_rand(1, 100000) / 100000.0);

        if ($holdoutRate > 0.0 && $roll <= $holdoutRate) {
            return [
                'action' => PolicyAction::ALLOW_SEND,
                'propensity' => $holdoutRate,
                'is_holdout' => true,
                'mailer' => $mailer,
                'rationale' => 'Exploration holdout send for unbiased IPW calibration (original: ' . $suppressAction . ').',
            ];
        }

        return [
            'action' => $suppressAction,
            'propensity' => 1.0 - $holdoutRate,
            'is_holdout' => false,
            'mailer' => $mailer,
            'rationale' => $rationale,
        ];
    }
}
