<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Tests\Contract;

use PHPUnit\Framework\TestCase;
use THorizons\EmailVerifier\Classification\ReplyClassificationRegistry;

/**
 * Golden contract tests for the versioned Reply-Classification Registry (R04, R29).
 */
final class ReplyRegistryGoldenTest extends TestCase
{
    private ReplyClassificationRegistry $registry;

    protected function setUp(): void
    {
        $this->registry = new ReplyClassificationRegistry(__DIR__ . '/../../resources/registry/smtp-replies-v1.json');
    }

    public function test_classifies_known_provider_and_generic_replies(): void
    {
        $cases = [
            ['gmail', 550, '5.1.1', '550-5.1.1 The email account that you tried to reach does not exist.', 'MAILBOX_NONEXISTENT'],
            ['microsoft_365', 550, '5.1.10', '550 5.1.10 RESOLVER.ADR.RecipientNotFound; Recipient not found by SMTP address lookup', 'MAILBOX_NONEXISTENT'],
            ['microsoft_365', 550, '5.4.1', '550 5.4.1 Recipient address rejected: Access denied. [DBEB]', 'MAILBOX_NONEXISTENT_DBEB'],
            ['yahoo', 554, null, "554 delivery error: dd This user doesn't have a yahoo.com account", 'MAILBOX_NONEXISTENT'],
            ['custom', 550, '5.1.0', '550 5.1.0 User unknown in virtual mailbox table', 'MAILBOX_NONEXISTENT_WEAK'],
            ['custom', 550, null, '550 No such user here', 'MAILBOX_NONEXISTENT_WEAK'],
            ['custom', 550, '5.1.1', '550 5.1.1 Client host rejected: blocked using zen.spamhaus.org', 'POLICY_REJECTION'],
            ['gmail', 550, '5.7.1', '550 5.7.1 Our system has detected an unusual rate of unsolicited mail', 'POLICY_REJECTION'],
            ['custom', 550, '5.2.1', '550 5.2.1 Mailbox disabled, not accepting messages', 'MAILBOX_DISABLED'],
            ['custom', 552, '5.2.2', '552 5.2.2 Mailbox full', 'MAILBOX_FULL'],
            ['custom', 451, '4.7.1', '451 4.7.1 Greylisted, try again later', 'TRANSIENT_OR_GREYLIST'],
            ['custom', 252, null, '252 Cannot VRFY user, but will accept message', 'INDETERMINATE_VRFY'],
            ['custom', 250, '2.1.5', '250 2.1.5 Ok', 'RCPT_ACCEPTED'],
            ['custom', 599, null, '599 Totally proprietary unrecognized response', 'UNKNOWN'],
        ];

        foreach ($cases as [$provider, $code, $enhanced, $text, $expectedClass]) {
            $res = $this->registry->classify($provider, $code, $enhanced, $text);
            $this->assertSame($expectedClass, $res->evidenceClass, "Failed golden case for [{$provider}] {$text}");
        }
    }
}
