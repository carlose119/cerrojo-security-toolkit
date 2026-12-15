<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Security\HeaderSnippetExporter;
use BastionSecurityWP\Security\SecurityHeadersPolicy;
use PHPUnit\Framework\TestCase;

final class HeaderSnippetExporterTest extends TestCase
{
    public function testNothingConfiguredReturnsAnExplicitEmptyMarker(): void
    {
        $snippets = HeaderSnippetExporter::export(false, [], true);

        self::assertSame(HeaderSnippetExporter::EMPTY_MARKER, $snippets['apache']);
        self::assertSame(HeaderSnippetExporter::EMPTY_MARKER, $snippets['nginx']);
        self::assertStringStartsWith('#', HeaderSnippetExporter::EMPTY_MARKER);
        self::assertStringContainsString('nothing to export', HeaderSnippetExporter::EMPTY_MARKER);
        self::assertStringNotContainsString('Header always set', $snippets['apache']);
        self::assertStringNotContainsString('add_header', $snippets['nginx']);
    }

    public function testBaselineOnlyOverHttpsProducesTheExactApacheAndNginxBlocks(): void
    {
        $snippets = HeaderSnippetExporter::export(true, [], true);

        self::assertSame(<<<'TXT'
# Cerrojo Security Toolkit - Apache mod_headers snippet.
# mod_headers must be enabled (for example: a2enmod headers).
# These server lines cover responses served without PHP (page cache or CDN).
# The PHP policy only adds headers that are absent and never overwrites an existing one.
<IfModule mod_headers.c>
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
</IfModule>

TXT, $snippets['apache']);

        self::assertSame(<<<'TXT'
# Cerrojo Security Toolkit - nginx snippet.
# These server lines cover responses served without PHP (page cache or CDN).
# The PHP policy only adds headers that are absent and never overwrites an existing one.
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;

TXT, $snippets['nginx']);
    }

    public function testBaselineOnlyOverHttpIsNotGatedAndMatchesTheHttpsBlock(): void
    {
        self::assertSame(
            HeaderSnippetExporter::export(true, [], true),
            HeaderSnippetExporter::export(true, [], false),
        );
    }

    public function testEachGroupContributesExactlyItsOwnHeaderLine(): void
    {
        foreach (SecurityHeadersPolicy::groupDefinitions() as $group => $definition) {
            $snippets = HeaderSnippetExporter::export(false, [$group], true);

            self::assertSame(1, preg_match_all('/^Header always set /m', $snippets['apache']), $group);
            self::assertStringContainsString(
                'Header always set ' . $definition['header'] . ' ' . HeaderSnippetExporter::quoteValue($definition['value']) . "\n",
                $snippets['apache'],
                $group,
            );
            self::assertSame(1, preg_match_all('/^add_header /m', $snippets['nginx']), $group);
            self::assertStringContainsString(
                'add_header ' . $definition['header'] . ' ' . HeaderSnippetExporter::quoteValue($definition['value']) . " always;\n",
                $snippets['nginx'],
                $group,
            );
        }
    }

    public function testHstsTrialIsGatedByHttpsReadinessLikeThePolicy(): void
    {
        $withoutHttps = HeaderSnippetExporter::export(false, ['hsts_trial'], false);
        self::assertSame(HeaderSnippetExporter::EMPTY_MARKER, $withoutHttps['apache']);
        self::assertSame(HeaderSnippetExporter::EMPTY_MARKER, $withoutHttps['nginx']);

        $withOtherGroup = HeaderSnippetExporter::export(false, ['framing', 'hsts_trial'], false);
        self::assertStringNotContainsString('Strict-Transport-Security', $withOtherGroup['apache']);
        self::assertStringNotContainsString('Strict-Transport-Security', $withOtherGroup['nginx']);
        self::assertStringContainsString('Header always set X-Frame-Options "SAMEORIGIN"', $withOtherGroup['apache']);

        $withHttps = HeaderSnippetExporter::export(false, ['hsts_trial'], true);
        self::assertStringContainsString('Header always set Strict-Transport-Security "max-age=86400"', $withHttps['apache']);
        self::assertStringContainsString('add_header Strict-Transport-Security "max-age=86400" always;', $withHttps['nginx']);
    }

    public function testSnippetHeadersAreExactlyWhatThePolicyWouldApplyForEveryState(): void
    {
        $groups = array_keys(SecurityHeadersPolicy::groupDefinitions());

        for ($mask = 0; $mask < (1 << count($groups)); ++$mask) {
            $enabled = [];
            foreach ($groups as $index => $group) {
                if (($mask & (1 << $index)) !== 0) {
                    $enabled[] = $group;
                }
            }

            foreach ([false, true] as $baseline) {
                foreach ([false, true] as $https) {
                    $policy = new SecurityHeadersPolicy(
                        static fn (): bool => $baseline,
                        static fn (): bool => true,
                        static fn (): array => $enabled,
                        static fn (): bool => true,
                        static fn (): bool => $https,
                    );

                    $applied = $policy->apply([]);
                    $snippets = HeaderSnippetExporter::export($baseline, $enabled, $https);
                    $state = ($baseline ? 'baseline ' : 'no baseline ') . ($https ? 'https ' : 'http ') . implode(',', $enabled);

                    if ($applied === []) {
                        self::assertSame(HeaderSnippetExporter::EMPTY_MARKER, $snippets['apache'], $state);
                        self::assertSame(HeaderSnippetExporter::EMPTY_MARKER, $snippets['nginx'], $state);
                        continue;
                    }

                    self::assertSame($applied, $this->parseApache($snippets['apache']), $state);
                    self::assertSame($applied, $this->parseNginx($snippets['nginx']), $state);
                }
            }
        }
    }

    public function testQuotingNeutralizesLineBreaksAndEscapesQuotesAndBackslashes(): void
    {
        self::assertSame('"nosniff"', HeaderSnippetExporter::quoteValue('nosniff'));

        $quoted = HeaderSnippetExporter::quoteValue("a\"b\r\nc\nd\\e");

        self::assertSame('"a\"b c d\\\\e"', $quoted);
        self::assertStringNotContainsString("\n", $quoted);
        self::assertStringNotContainsString("\r", $quoted);
        self::assertStringNotContainsString("\0", HeaderSnippetExporter::quoteValue("a\0b"));
    }

    public function testSnippetsStateEachHonestLimitInTheirComments(): void
    {
        $snippets = HeaderSnippetExporter::export(true, ['framing'], true);

        self::assertStringContainsString('# mod_headers must be enabled', $snippets['apache']);

        foreach ([$snippets['apache'], $snippets['nginx']] as $snippet) {
            self::assertStringContainsString('These server lines cover responses served without PHP (page cache or CDN).', $snippet);
            self::assertStringContainsString('The PHP policy only adds headers that are absent and never overwrites an existing one.', $snippet);
        }
    }

    /** @return array<string, string> */
    private function parseApache(string $snippet): array
    {
        preg_match_all('/^Header always set ([^ ]+) "(.*)"$/m', $snippet, $matches, PREG_SET_ORDER);

        $headers = [];
        foreach ($matches as $match) {
            $headers[$match[1]] = $match[2];
        }

        return $headers;
    }

    /** @return array<string, string> */
    private function parseNginx(string $snippet): array
    {
        preg_match_all('/^add_header ([^ ]+) "(.*)" always;$/m', $snippet, $matches, PREG_SET_ORDER);

        $headers = [];
        foreach ($matches as $match) {
            $headers[$match[1]] = $match[2];
        }

        return $headers;
    }
}
