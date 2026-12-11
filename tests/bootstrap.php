<?php

declare(strict_types=1);

/**
 * PHPUnit bootstrap.
 *
 * The unit suite runs without WordPress, so the production code's i18n calls
 * would be undefined functions. These stubs return the English source string:
 * a test that asserts on a message compares against the string the translation
 * catalogue is keyed on, never against a translation, so the catalogue's
 * completeness is checked by TranslationCatalogueTest and the message shape by
 * the tool's own tests.
 *
 * Each declaration is guarded, so the per-file stubs that predate this file stay
 * valid and nothing is declared twice.
 */
if (! function_exists('__')) {
    function __(string $text, string $domain = 'default'): string
    {
        return $text;
    }
}

if (! function_exists('_n')) {
    function _n(string $single, string $plural, int $number, string $domain = 'default'): string
    {
        return $number === 1 ? $single : $plural;
    }
}

require __DIR__ . '/../vendor/autoload.php';
