<?php

declare(strict_types=1);

/**
 * Zero-dependency standalone test runner for offline/sandbox verification
 * when vendor/phpunit is not installed. Executes the exact same PHPUnit test
 * classes (ReplyRegistryGoldenTest and EdgeCaseMatrixTest).
 */

namespace PHPUnit\Framework {
    if (!class_exists(TestCase::class)) {
        abstract class TestCase
        {
            public int $assertions = 0;

            protected function setUp(): void
            {
            }

            public function runSetUp(): void
            {
                $this->setUp();
            }

            /** @param mixed $expected @param mixed $actual */
            protected function assertSame($expected, $actual, string $message = ''): void
            {
                $this->assertions++;
                if ($expected !== $actual) {
                    throw new \RuntimeException(sprintf(
                        'Failed asserting that %s is identical to %s. %s',
                        var_export($actual, true),
                        var_export($expected, true),
                        $message
                    ));
                }
            }

            /** @param mixed $expected @param mixed $actual */
            protected function assertNotSame($expected, $actual, string $message = ''): void
            {
                $this->assertions++;
                if ($expected === $actual) {
                    throw new \RuntimeException('Failed asserting values are not identical. ' . $message);
                }
            }

            protected function assertTrue(bool $cond, string $message = ''): void
            {
                $this->assertions++;
                if ($cond !== true) {
                    throw new \RuntimeException('Failed asserting true. ' . $message);
                }
            }

            protected function assertFalse(bool $cond, string $message = ''): void
            {
                $this->assertions++;
                if ($cond !== false) {
                    throw new \RuntimeException('Failed asserting false. ' . $message);
                }
            }

            /** @param mixed $val */
            protected function assertNull($val, string $message = ''): void
            {
                $this->assertions++;
                if ($val !== null) {
                    throw new \RuntimeException('Failed asserting null. ' . $message);
                }
            }

            /** @param mixed $val */
            protected function assertNotNull($val, string $message = ''): void
            {
                $this->assertions++;
                if ($val === null) {
                    throw new \RuntimeException('Failed asserting not null. ' . $message);
                }
            }

            /** @param mixed $val */
            protected function assertNotEmpty($val, string $message = ''): void
            {
                $this->assertions++;
                if (empty($val)) {
                    throw new \RuntimeException('Failed asserting not empty. ' . $message);
                }
            }

            /** @param mixed $needle @param array<mixed> $haystack */
            protected function assertContains($needle, array $haystack, string $message = ''): void
            {
                $this->assertions++;
                if (!in_array($needle, $haystack, true)) {
                    throw new \RuntimeException('Failed asserting array contains ' . var_export($needle, true) . '. ' . $message);
                }
            }

            /** @param int|float $expected @param int|float $actual */
            protected function assertGreaterThanOrEqual($expected, $actual, string $message = ''): void
            {
                $this->assertions++;
                if ($actual < $expected) {
                    throw new \RuntimeException("Failed asserting {$actual} >= {$expected}. {$message}");
                }
            }
        }
    }
}

namespace {
    spl_autoload_register(static function (string $class): void {
        $prefixes = [
            'THorizons\\EmailVerifier\\Tests\\' => __DIR__ . '/',
            'THorizons\\EmailVerifier\\' => __DIR__ . '/../src/',
        ];
        foreach ($prefixes as $prefix => $baseDir) {
            if (str_starts_with($class, $prefix)) {
                $rel = str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
                $file = $baseDir . $rel;
                if (is_file($file)) {
                    require_once $file;
                }
                return;
            }
        }
    });

    $testClasses = [
        \THorizons\EmailVerifier\Tests\Contract\ReplyRegistryGoldenTest::class,
        \THorizons\EmailVerifier\Tests\Feature\EdgeCaseMatrixTest::class,
        \THorizons\EmailVerifier\Tests\Feature\BugFixesRegressionTest::class,
        \THorizons\EmailVerifier\Tests\Feature\ThirdReviewRegressionTest::class,
    ];

    $passed = 0;
    $failed = 0;
    $assertions = 0;

    foreach ($testClasses as $class) {
        $ref = new ReflectionClass($class);
        foreach ($ref->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
            if (!str_starts_with($method->getName(), 'test_')) {
                continue;
            }
            /** @var \PHPUnit\Framework\TestCase $instance */
            $instance = $ref->newInstance();
            try {
                $instance->runSetUp();
                $method->invoke($instance);
                $passed++;
                $assertions += $instance->assertions;
                echo "[PASS] {$ref->getShortName()}::{$method->getName()} ({$instance->assertions} assertions)\n";
            } catch (Throwable $e) {
                $failed++;
                echo "[FAIL] {$ref->getShortName()}::{$method->getName()}: {$e->getMessage()}\n";
            }
        }
    }

    echo "\nSummary: {$passed} passed, {$failed} failed, {$assertions} assertions.\n";
    exit($failed > 0 ? 1 : 0);
}
