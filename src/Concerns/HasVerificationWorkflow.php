<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Concerns;

use ReflectionClass;
use THorizons\EmailVerifier\Attributes\VerificationWorkflow;
use THorizons\EmailVerifier\Data\WorkflowClass;

/**
 * Plug-and-play trait for Laravel Mailables so #[VerificationWorkflow] is reliably
 * propagated into Symfony Mailer headers before MessageSending fires (Bug #12).
 */
trait HasVerificationWorkflow
{
    public function resolveVerificationWorkflow(): string
    {
        $ref = new ReflectionClass($this);
        $attrs = $ref->getAttributes(VerificationWorkflow::class);
        if (count($attrs) > 0) {
            /** @var VerificationWorkflow $instance */
            $instance = $attrs[0]->newInstance();
            return $instance->workflow;
        }

        return WorkflowClass::TRANSACTIONAL_STD;
    }

    /**
     * Call inside your Mailable's build() or headers() method (or automatically via withSymfonyMessage).
     */
    protected function attachVerificationWorkflowHeader(): self
    {
        $workflow = $this->resolveVerificationWorkflow();
        if (method_exists($this, 'withSymfonyMessage')) {
            $this->withSymfonyMessage(static function ($message) use ($workflow): void {
                $headers = $message->getHeaders();
                if (!$headers->has('X-EV-Workflow')) {
                    $headers->addTextHeader('X-EV-Workflow', $workflow);
                }
            });
        }
        return $this;
    }
}
