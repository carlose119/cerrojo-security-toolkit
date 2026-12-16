<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Throwable;

/**
 * Light suspicious-code heuristic over the content of a changed watched file.
 *
 * A hit is a signal, never a verdict: it says the file's content deserves a
 * human look, not that the site is compromised, and a clean scan says nothing
 * about whether the file is safe. The scan is pure: it reads no file, writes
 * nothing, calls no WordPress global and never throws. The caller bounds the
 * content it hands in (see HEURISTIC_BYTES) and reports a file it could not
 * read as unverified instead of calling this class.
 *
 * The closed set of signal codes and the pattern each one matches
 * (case-insensitive for the function names):
 *
 * - `eval`: the `eval(` call.
 * - `base64_decode`: the `base64_decode(` call.
 * - `gzinflate`: the `gzinflate(` call.
 * - `assert`: the `assert(` call.
 * - `preg_replace_e`: a `preg_replace` call whose first argument is a quoted
 *   pattern literal carrying the `/e` modifier.
 * - `create_function`: the `create_function(` call.
 * - `remote_include`: an `include`, `include_once`, `require` or
 *   `require_once` whose argument references a URL (`http://`, `https://`,
 *   `ftp://`, `data://`, `php://`) or a superglobal (`$_GET`, `$_POST`,
 *   `$_REQUEST`, `$_COOKIE`).
 * - `obfuscated_blob`: a quoted string literal whose body is at least 300
 *   characters long and consists only of base64 characters (`A-Za-z0-9+/=`)
 *   and `\xHH` hex escapes.
 *
 * A near miss — a longer identifier containing one of the function names, a
 * `preg_replace` without `/e`, a plain `include` — reports nothing. A name that
 * is part of another identifier (preceded by a word character, `$`, `>` or `:`)
 * is not a call to the watched function.
 */
final class SuspiciousCodeHeuristic
{
    /** The most bytes of a changed file the heuristic is ever asked to scan. */
    public const HEURISTIC_BYTES = 524288;

    /** The shortest quoted literal that reads as an obfuscated blob, in characters. */
    private const MIN_OBFUSCATED_BLOB_BYTES = 300;

    /** @var array<string, string> pattern per function-call signal code */
    private const CALL_PATTERNS = [
        'assert' => '/(?<![A-Za-z0-9_$>:])assert\s*\(/i',
        'base64_decode' => '/(?<![A-Za-z0-9_$>:])base64_decode\s*\(/i',
        'create_function' => '/(?<![A-Za-z0-9_$>:])create_function\s*\(/i',
        'eval' => '/(?<![A-Za-z0-9_$>:])eval\s*\(/i',
        'gzinflate' => '/(?<![A-Za-z0-9_$>:])gzinflate\s*\(/i',
    ];

    /** A `preg_replace` call whose first argument is a quoted string literal; the literal itself decides the `/e` modifier. */
    private const PREG_REPLACE_PATTERN = '/(?<![A-Za-z0-9_$>:])preg_replace\s*\(\s*([\'"])([^\'"]{0,500})\1/i';

    /** An include-family construct followed, before the statement ends, by a URL or a superglobal. */
    private const REMOTE_INCLUDE_PATTERN = '/(?<![A-Za-z0-9_$>:])(?:include|require)(?:_once)?(?![A-Za-z0-9_])\s*(?:\(\s*)?[^;\n]{0,200}?(?:https?:\/\/|ftp:\/\/|data:\/\/|php:\/\/|\$_(?:GET|POST|REQUEST|COOKIE)(?![A-Za-z0-9_]))/i';

    /** One quoted string literal made only of base64 characters and `\xHH` escapes; its length is measured after the match. */
    private const OBFUSCATED_BLOB_PATTERN = '/([\'"])((?:(?:\\\\x[0-9A-Fa-f]{2})|[A-Za-z0-9+\/=])*)\1/';

    /**
     * The sorted, unique signal codes the content matched, from the closed set
     * documented above. An empty list means no pattern matched, never that the
     * content is safe.
     *
     * @return list<string>
     */
    public function scan(string $content): array
    {
        if ($content === '') {
            return [];
        }

        $signals = [];
        try {
            foreach (self::CALL_PATTERNS as $code => $pattern) {
                if (preg_match($pattern, $content) === 1) {
                    $signals[$code] = true;
                }
            }

            if (self::hasEvalPattern($content)) {
                $signals['preg_replace_e'] = true;
            }

            if (preg_match(self::REMOTE_INCLUDE_PATTERN, $content) === 1) {
                $signals['remote_include'] = true;
            }

            if (self::hasObfuscatedBlob($content)) {
                $signals['obfuscated_blob'] = true;
            }
        } catch (Throwable) {
            // A heuristic never throws: whatever matched before a failure stands.
        }

        $codes = array_keys($signals);
        sort($codes, SORT_STRING);

        return $codes;
    }

    private static function hasEvalPattern(string $content): bool
    {
        $matches = [];
        if (preg_match_all(self::PREG_REPLACE_PATTERN, $content, $matches) < 1) {
            return false;
        }

        foreach ($matches[2] as $literal) {
            if (self::carriesEvalModifier((string) $literal)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a quoted pattern literal ends with the `e` modifier: the last
     * occurrence of its opening delimiter closes the pattern and everything
     * after it is a letters-only modifier list that includes `e`. A pattern
     * with no modifier list (the common case) carries no `/e`.
     */
    private static function carriesEvalModifier(string $literal): bool
    {
        $literal = trim($literal);
        if ($literal === '') {
            return false;
        }

        $delimiter = $literal[0];
        if (ctype_alnum($delimiter) || ctype_space($delimiter) || $delimiter === '\\') {
            return false;
        }

        // A bracket-style delimiter closes with its pair; everything else
        // closes with itself.
        $closing = match ($delimiter) {
            '(' => ')',
            '[' => ']',
            '{' => '}',
            '<' => '>',
            default => $delimiter,
        };

        $end = strrpos($literal, $closing);
        if ($end === false || $end === 0) {
            return false;
        }

        $modifiers = substr($literal, $end + 1);

        return $modifiers !== ''
            && str_contains($modifiers, 'e')
            && preg_match('/^[a-zA-Z]+$/', $modifiers) === 1;
    }

    private static function hasObfuscatedBlob(string $content): bool
    {
        $matches = [];
        if (preg_match_all(self::OBFUSCATED_BLOB_PATTERN, $content, $matches) < 1) {
            return false;
        }

        foreach ($matches[2] as $body) {
            if (strlen((string) $body) >= self::MIN_OBFUSCATED_BLOB_BYTES) {
                return true;
            }
        }

        return false;
    }
}
