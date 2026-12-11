<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use PHPUnit\Framework\TestCase;

/**
 * The declared compatibility target is only honest while the three places that
 * carry it agree: the published readme header, the release archive the hosted
 * integration job installs, and the version that smoke run asserts. A revert of
 * any one of them used to leave every local test green, so the declaration could
 * drift away from the only evidence behind it without a failure.
 */
final class CompatibilityDeclarationTest extends TestCase
{
    /**
     * The relaxed version fragment: a declared WordPress version needs at least
     * a major and a minor part and may carry a patch part. It lives in one
     * named place so the rejection test below exercises the same definition
     * the enforcement patterns use, instead of a private copy that can drift
     * away from what actually enforces the declaration.
     */
    private const VERSION_FRAGMENT = '\d+\.\d+(?:\.\d+)?';

    /** The readme.txt declaration pattern, built from the shared fragment. */
    private const DECLARATION_PATTERN = '/^Tested up to: (' . self::VERSION_FRAGMENT . ')\r?$/m';

    public function testDeclaredTestedUpToMatchesThePinnedIntegrationFixture(): void
    {
        $root = dirname(__DIR__, 2);
        $readme = (string) file_get_contents($root . '/readme.txt');
        self::assertSame(1, preg_match(self::DECLARATION_PATTERN, $readme, $readmeMatch), 'readme.txt must declare a version with at least a major and a minor part.');
        $declared = $readmeMatch[1];

        $workflow = (string) file_get_contents($root . '/.github/workflows/ci.yml');
        self::assertSame(1, preg_match('~downloads\.wordpress\.org/release/wordpress-(' . self::VERSION_FRAGMENT . ')\.zip~', $workflow, $fixtureMatch), 'ci.yml must pin a WordPress release archive.');
        self::assertSame($declared, $fixtureMatch[1], 'The pinned fixture must be the version readme.txt declares.');

        $smoke = (string) file_get_contents($root . '/tests/Integration/WordPressSmoke.php');
        self::assertSame(1, preg_match("/get_bloginfo\\('version'\\) === '(" . self::VERSION_FRAGMENT . ")'/", $smoke, $smokeMatch), 'WordPressSmoke.php must assert an exact version.');
        self::assertSame($declared, $smokeMatch[1], 'The smoke assertion must be the version readme.txt declares.');

        self::assertMatchesRegularExpression('/^\s+WP_SHA256: [0-9a-f]{64}\r?$/m', $workflow, 'ci.yml must pin a full WP_SHA256.');
    }

    public function testDocumentedCompatibilityTargetMatchesTheDeclaration(): void
    {
        $root = dirname(__DIR__, 2);
        $readme = (string) file_get_contents($root . '/readme.txt');
        self::assertSame(1, preg_match(self::DECLARATION_PATTERN, $readme, $readmeMatch));
        $declared = $readmeMatch[1];

        $documentation = (string) file_get_contents($root . '/README.md');
        self::assertStringContainsString('- WordPress 6.8 through ' . $declared, $documentation, 'README.md compatibility target must match readme.txt.');
        self::assertStringContainsString('WordPress ' . $declared . ', WooCommerce', $documentation, 'README.md CI-tuple sentence must match readme.txt.');

        $config = (string) file_get_contents($root . '/openspec/config.yaml');
        self::assertStringContainsString('wordpress_compatibility: "6.8 through ' . $declared . '"', $config, 'openspec/config.yaml must match readme.txt.');
    }

    /**
     * The declaration pattern accepts two-part versions, so WordPress releases
     * without a patch component can be declared. This guards the relaxation in
     * the direction that matters: a value that is not a version still fails.
     * The pattern asserted here is the shared DECLARATION_PATTERN constant,
     * compiled from the same VERSION_FRAGMENT the enforcement patterns use, so
     * a change to that definition is caught by this test and not only by the
     * assertion sites it happens to reach.
     */
    public function testDeclarationPatternRejectsValuesThatAreNotVersions(): void
    {
        $rejected = ['Tested up to: 7', 'Tested up to: 7.2-beta', 'Tested up to: 7.', 'Tested up to: x.y.z'];
        foreach ($rejected as $declaration) {
            self::assertSame(0, preg_match(self::DECLARATION_PATTERN, $declaration), sprintf('The pattern must reject %s.', var_export($declaration, true)));
        }

        $accepted = ['Tested up to: 7.2', 'Tested up to: 7.2.1'];
        foreach ($accepted as $declaration) {
            self::assertSame(1, preg_match(self::DECLARATION_PATTERN, $declaration), sprintf('The pattern must accept %s.', var_export($declaration, true)));
        }
    }
}
