<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

/**
 * Renders the current security header state as server-level snippets.
 *
 * PHP only reaches responses WordPress renders, so the snippet is the honest
 * way to cover what a page cache or a CDN serves without PHP. The exported
 * set is resolved by the policy itself, so the snippets cannot promise a header
 * the PHP policy would not emit for the same state.
 */
final class HeaderSnippetExporter
{
    /** Shown instead of a header block when nothing is configured. */
    public const EMPTY_MARKER = '# No Cerrojo security headers are enabled: nothing to export.';

    /**
     * @param array<array-key, mixed> $enabledGroupIds enabled group ids for the exported state
     * @return array{apache: string, nginx: string}
     */
    public static function export(bool $baselineEnabled, array $enabledGroupIds, bool $httpsReady): array
    {
        $headers = SecurityHeadersPolicy::resolveHeaders($baselineEnabled, $enabledGroupIds, $httpsReady);

        if ($headers === []) {
            return ['apache' => self::EMPTY_MARKER, 'nginx' => self::EMPTY_MARKER];
        }

        return [
            'apache' => self::apache($headers),
            'nginx' => self::nginx($headers),
        ];
    }

    /**
     * Quotes one header value safely for both snippets.
     *
     * Line breaks are neutralized because a header value cannot carry one: an
     * injected line break would become a second server directive.
     */
    public static function quoteValue(string $value): string
    {
        $neutralized = str_replace(["\r\n", "\r", "\n", "\0"], ' ', $value);
        $escaped = str_replace(['\\', '"'], ['\\\\', '\\"'], $neutralized);

        return '"' . $escaped . '"';
    }

    /** @param array<string, string> $headers */
    private static function apache(array $headers): string
    {
        $lines = [
            '# Cerrojo Security Toolkit - Apache mod_headers snippet.',
            '# mod_headers must be enabled (for example: a2enmod headers).',
            '# These server lines cover responses served without PHP (page cache or CDN).',
            '# The PHP policy only adds headers that are absent and never overwrites an existing one.',
            '<IfModule mod_headers.c>',
        ];

        foreach ($headers as $name => $value) {
            $lines[] = 'Header always set ' . $name . ' ' . self::quoteValue($value);
        }

        $lines[] = '</IfModule>';

        return implode("\n", $lines) . "\n";
    }

    /** @param array<string, string> $headers */
    private static function nginx(array $headers): string
    {
        $lines = [
            '# Cerrojo Security Toolkit - nginx snippet.',
            '# These server lines cover responses served without PHP (page cache or CDN).',
            '# The PHP policy only adds headers that are absent and never overwrites an existing one.',
        ];

        foreach ($headers as $name => $value) {
            $lines[] = 'add_header ' . $name . ' ' . self::quoteValue($value) . ' always;';
        }

        return implode("\n", $lines) . "\n";
    }
}
