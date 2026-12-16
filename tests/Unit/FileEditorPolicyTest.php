<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Security\FileEditorPolicy;
use PHPUnit\Framework\TestCase;

final class FileEditorPolicyTest extends TestCase
{
    public function testEnabledPluginOptionDefinesAndOwnsEffectiveLock(): void
    {
        $defined = false;
        $value = null;
        $policy = $this->policy(
            true,
            false,
            static function () use (&$defined, &$value): array {
                return ['defined' => $defined, 'value' => $value];
            },
            static function (bool $newValue) use (&$defined, &$value): bool {
                $defined = true;
                $value = $newValue;

                return true;
            },
        );

        $policy->enforce();
        $state = $policy->state();

        self::assertTrue($state['effective_disabled']);
        self::assertTrue($state['plugin_managed']);
        self::assertFalse($state['external_defined']);
    }

    public function testExternalTrueConstantIsPreservedAndNeverClaimedAsPluginManaged(): void
    {
        $defineCalls = 0;
        $policy = $this->policy(
            true,
            false,
            static fn (): array => ['defined' => true, 'value' => true],
            static function () use (&$defineCalls): bool {
                $defineCalls++;

                return true;
            },
        );

        $policy->enforce();
        $state = $policy->state();

        self::assertSame(0, $defineCalls);
        self::assertTrue($state['effective_disabled']);
        self::assertFalse($state['plugin_managed']);
        self::assertTrue($state['external_defined']);
        self::assertTrue($state['external_value']);
    }

    public function testExternalFalseConstantBlocksEnforcementTruthfully(): void
    {
        $policy = $this->policy(
            true,
            false,
            static fn (): array => ['defined' => true, 'value' => false],
            static fn (): bool => self::fail('The external constant must not be redefined.'),
        );

        $policy->enforce();
        $state = $policy->state();

        self::assertFalse($state['effective_disabled']);
        self::assertFalse($state['plugin_managed']);
        self::assertTrue($state['external_defined']);
        self::assertFalse($state['external_value']);
    }

    public function testEnableDisablePersistenceIsAllowlistedAndIdempotent(): void
    {
        $stored = false;
        $writes = [];
        $policy = new FileEditorPolicy(
            static function () use (&$stored): bool {
                return $stored;
            },
            static function (bool $enabled) use (&$stored, &$writes): bool {
                $stored = $enabled;
                $writes[] = $enabled;

                return true;
            },
            static fn (): bool => false,
            static fn (): array => ['defined' => false, 'value' => null],
            static fn (): bool => true,
        );

        self::assertSame('updated', $policy->setEnabled(true));
        self::assertSame('unchanged', $policy->setEnabled(true));
        self::assertSame('updated', $policy->setEnabled(false));
        self::assertSame('unchanged', $policy->setEnabled(false));
        self::assertSame([true, false], $writes);
    }

    public function testExternalDefinitionAllowsClearingStalePluginOptionButNotEnablingIt(): void
    {
        $stored = true;
        $writes = [];
        $policy = new FileEditorPolicy(
            static function () use (&$stored): bool {
                return $stored;
            },
            static function (bool $enabled) use (&$stored, &$writes): bool {
                $stored = $enabled;
                $writes[] = $enabled;

                return true;
            },
            static fn (): bool => false,
            static fn (): array => ['defined' => true, 'value' => true],
            static fn (): bool => true,
        );

        self::assertSame('updated', $policy->setEnabled(false));
        self::assertSame('external_conflict', $policy->setEnabled(true));
        self::assertSame([false], $writes);
    }

    public function testMultisiteEnableWritesOptionAndDefinesConstantLikeSingleSite(): void
    {
        $stored = false;
        $defined = false;
        $value = null;
        $writes = [];
        $policy = new FileEditorPolicy(
            static function () use (&$stored): bool {
                return $stored;
            },
            static function (bool $enabled) use (&$stored, &$writes): bool {
                $stored = $enabled;
                $writes[] = $enabled;

                return true;
            },
            static fn (): bool => true,
            static function () use (&$defined, &$value): array {
                return ['defined' => $defined, 'value' => $value];
            },
            static function (bool $newValue) use (&$defined, &$value): bool {
                $defined = true;
                $value = $newValue;

                return true;
            },
        );

        self::assertTrue($policy->state()['available']);

        $policy->enforce();
        self::assertFalse($defined, 'A disabled multisite option must not define the constant.');

        self::assertSame('updated', $policy->setEnabled(true));
        self::assertSame([true], $writes);
        self::assertTrue($stored);

        $policy->enforce();
        $state = $policy->state();

        self::assertTrue($defined);
        self::assertTrue($value);
        self::assertTrue($state['available']);
        self::assertTrue($state['effective_disabled']);
        self::assertTrue($state['plugin_managed']);
        self::assertFalse($state['external_defined']);
    }

    public function testMultisiteSetEnabledFollowsFullOutcomeMatrixAndNeverReturnsUnavailable(): void
    {
        $stored = false;
        $writes = [];
        $policy = $this->multisitePolicy($stored, $writes, true, ['defined' => false, 'value' => null]);
        self::assertSame('unchanged', $policy->setEnabled(false));
        self::assertSame([], $writes);

        $stored = true;
        $writes = [];
        $policy = $this->multisitePolicy($stored, $writes, true, ['defined' => false, 'value' => null]);
        self::assertSame('unchanged', $policy->setEnabled(true));
        self::assertSame([], $writes);

        $stored = false;
        $writes = [];
        $policy = $this->multisitePolicy($stored, $writes, true, ['defined' => false, 'value' => null]);
        self::assertSame('updated', $policy->setEnabled(true));
        self::assertSame([true], $writes);

        $stored = false;
        $writes = [];
        $policy = $this->multisitePolicy($stored, $writes, true, ['defined' => true, 'value' => true]);
        self::assertSame('external_conflict', $policy->setEnabled(true));
        self::assertSame([], $writes);

        $stored = true;
        $writes = [];
        $policy = $this->multisitePolicy($stored, $writes, true, ['defined' => true, 'value' => true]);
        self::assertSame('updated', $policy->setEnabled(false));
        self::assertSame([false], $writes);

        $stored = false;
        $writes = [];
        $policy = $this->multisitePolicy($stored, $writes, false, ['defined' => false, 'value' => null]);
        self::assertSame('write_failed', $policy->setEnabled(true));
        self::assertFalse($stored);
        self::assertSame([true], $writes);
    }

    /**
     * @param list<bool> $writes
     * @param array{defined: bool, value: ?bool} $constant
     */
    private function multisitePolicy(bool &$stored, array &$writes, bool $writeResult, array $constant): FileEditorPolicy
    {
        return new FileEditorPolicy(
            static function () use (&$stored): bool {
                return $stored;
            },
            static function (bool $enabled) use (&$stored, &$writes, $writeResult): bool {
                $writes[] = $enabled;
                if ($writeResult) {
                    $stored = $enabled;
                }

                return $writeResult;
            },
            static fn (): bool => true,
            static fn (): array => $constant,
            static fn (): bool => true,
        );
    }

    /**
     * @param callable(): array{defined: bool, value: ?bool} $constantState
     * @param callable(bool): bool $defineConstant
     */
    private function policy(bool $option, bool $multisite, callable $constantState, callable $defineConstant): FileEditorPolicy
    {
        return new FileEditorPolicy(
            static fn (): bool => $option,
            static fn (): bool => true,
            static fn (): bool => $multisite,
            $constantState,
            $defineConstant,
        );
    }
}
