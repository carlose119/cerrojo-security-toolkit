<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use FilesystemIterator;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

/**
 * Every shipped text file must be valid UTF-8: one lone byte reached the panel
 * as a broken glyph, and invalid bytes can also break a database write.
 */
final class ShippedTextEncodingTest extends TestCase
{
    public function testEveryShippedTextFileIsValidUtf8(): void
    {
        $root = dirname(__DIR__, 2);
        $files = [
            $root . '/README.md',
            $root . '/readme.txt',
            $root . '/LICENSE',
            $root . '/composer.json',
            $root . '/cerrojo-security-toolkit.php',
            $root . '/uninstall.php',
        ];
        foreach ([$root . '/src', $root . '/assets', $root . '/languages'] as $directory) {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS),
            );
            foreach ($iterator as $file) {
                if (! $file->isFile()) {
                    continue;
                }
                $extension = strtolower($file->getExtension());
                if (in_array($extension, ['php', 'css', 'js', 'po', 'pot', 'txt', 'md'], true)) {
                    $files[] = $file->getPathname();
                }
            }
        }

        $invalid = [];
        foreach (array_unique($files) as $file) {
            $bytes = (string) file_get_contents($file);
            if (preg_match('//u', $bytes) !== 1) {
                $invalid[] = substr($file, strlen($root) + 1);
            }
        }

        self::assertSame([], $invalid, 'Shipped text files must be valid UTF-8.');
    }

    public function testTheKnownVulnerabilitySourceSeparatorIsTheUtf8MiddleDot(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Admin/KnownVulnerabilitiesAdmin.php');

        self::assertStringNotContainsString("\xB7", preg_replace('~\xC2\xB7~', '', $source), 'A lone 0xB7 byte is invalid UTF-8.');
        self::assertStringContainsString("' \xC2\xB7 '", $source);
    }
}
