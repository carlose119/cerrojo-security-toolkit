<?php

declare(strict_types=1);

namespace BastionSecurityWP;

use Closure;
use Throwable;

/**
 * Persisted baseline manifest of watched code files: which relative paths
 * exist under the watched surfaces and what sha256 each one has, so far.
 *
 * The stored manifest is signed with an HMAC keyed by the site's `auth` salt,
 * which lives outside the database, so `read()` reports a manifest rewritten
 * outside this class as `tampered` and a pre-signature manifest as `legacy`
 * instead of trusting either as the stored baseline.
 *
 * The manifest is a rolling record: `files` maps a watched path to its
 * sha256, or to null when the path is watched but has not been hashed in a
 * rotation cycle yet. It transforms only the enumeration and hash map it is
 * given. It never reads the filesystem, never resolves absolute paths, and
 * never touches a watched file: the stored payload carries hashes of already
 * computed content only.
 */
final class FileIntegrityBaseline
{
    public const OPTION_NAME = 'bastion_security_wp_file_integrity_baseline';
    public const SCHEMA_VERSION = 5;

    /** The stored key order of a signed manifest; any other order is not this schema. */
    private const SIGNED_KEYS = ['schema', 'captured_at', 'files', 'total', 'truncated', 'cursor', 'surfaces', 'signature'];
    /** The schema-4 signed key order: no recorded watched-surface selection. */
    private const LEGACY_SIGNED_KEYS = ['schema', 'captured_at', 'files', 'total', 'truncated', 'cursor', 'signature'];
    /** The schema-3 key order: a rotation cursor, no signature. */
    private const CURSOR_KEYS = ['schema', 'captured_at', 'files', 'total', 'truncated', 'cursor'];
    /** The schema-1 key order: no cursor, no signature. */
    private const UNSIGNED_KEYS = ['schema', 'captured_at', 'files', 'total', 'truncated'];
    /**
     * Footprint guard on the stored option, not a coverage bound: every watched
     * path is kept — with its hash when known, with null until its hashing
     * turn — so rotation never silently drops coverage. Ten thousand paths
     * plus their hashes stay within a few hundred kilobytes even at the
     * extreme; beyond the guard, capture keeps only the first MAX_PATHS paths
     * in sorted order, sets `truncated` to true, and keeps `total` as the real
     * count of valid entries. Because the manifest is no longer complete then,
     * the panel reports bounded coverage instead of a clean result (S11, S12).
     */
    public const MAX_PATHS = 10000;
    /** Hard cap on one stored relative path, in bytes, not characters. */
    public const MAX_PATH_BYTES = 400;

    private Closure $readOption;
    private Closure $writeOption;
    private Closure $clock;
    /** @var Closure(): string */
    private Closure $salt;

    public function __construct(
        ?callable $readOption = null,
        ?callable $writeOption = null,
        ?callable $clock = null,
        ?callable $salt = null,
    ) {
        $this->readOption = Closure::fromCallable($readOption ?? static fn (): mixed => \get_option(self::OPTION_NAME, null));
        $this->writeOption = Closure::fromCallable($writeOption ?? static fn (array $value): bool => \update_option(self::OPTION_NAME, $value));
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => time());
        $this->salt = Closure::fromCallable($salt ?? static fn (): string => \function_exists('wp_salt') ? (string) \wp_salt('auth') : '');
    }

    /**
     * Merge the selected surfaces' enumeration of this cycle with its hash slice
     * and persist the rolling manifest. For every enumerated path the stored hash
     * is the one hashed this cycle, else the previous manifest's hash for
     * that path, else null (a watched path whose turn has not come). Paths
     * that left the enumeration are dropped; the manifest is enumeration-
     * driven, so a stale hash entry only affects paths that still exist.
     *
     * A deselected surface's entries are what a selection must never erase:
     * their previous entries are carried into the merged manifest untouched
     * (hash exactly as stored, including null), so deselecting a surface does
     * not drop its paths and re-electing it does not report its own paths as
     * added. They are frozen, though: they are not compared and not refreshed
     * until the surface is selected again.
     * Returns false (writing nothing) when the clock or the capture timestamp
     * is unusable, when any entry is malformed, when the site's signing key is
     * unusable, or when the option write fails.
     *
     * The stored `truncated` flag describes the footprint guard only. The
     * rotation progress of the cycle (`cursor`, `total`) is honest: the cursor
     * names the last path hashed this cycle, so the next cycle continues after
     * it and wraps: no watched file stays outside coverage forever.
     *
     * @param array<mixed> $hashes Raw map<string relativePath, string|null sha256> hashed this cycle.
     * @param list<mixed> $paths the complete, sorted enumerated candidate keys of this cycle, already narrowed to the selected surfaces.
     * @param list<string>|null $surfaces the watched-surface selection this capture was scoped to; null keeps the enumeration-driven merge of every earlier caller.
     */
    public function capture(array $hashes, array $paths, ?string $cursor = null, ?int $now = null, ?array $surfaces = null): bool
    {
        try {
            $clockNow = ($this->clock)();
            if (! is_int($clockNow) || $clockNow < 1) {
                return false;
            }

            $now ??= $clockNow;
            if ($now < 1 || $now > $clockNow + 86400) {
                return false;
            }

            if ($cursor !== null && ! self::isSafePath($cursor)) {
                return false;
            }

            $recordedSurfaces = null;
            if ($surfaces !== null) {
                $recordedSurfaces = self::normalizeSurfaceSelection($surfaces);
                if ($recordedSurfaces === null) {
                    return false;
                }
            }

            foreach ($hashes as $path => $hash) {
                if (! self::isSafePath($path) || ($hash !== null && ! self::isSha256($hash))) {
                    return false;
                }
            }

            foreach ($paths as $path) {
                if (! self::isSafePath($path)) {
                    return false;
                }
            }

            $previous = $this->read();
            // Hashes are carried forward only from a manifest whose signature
            // verifies. Carrying them from an untrusted one would launder a
            // forged hash into the freshly signed manifest.
            $previousFiles = is_array($previous) && $previous['trust'] === 'signed' ? $previous['files'] : [];
            $merged = [];
            foreach ($paths as $path) {
                if (array_key_exists($path, $hashes)) {
                    $merged[$path] = $hashes[$path];
                    continue;
                }

                $merged[$path] = self::isSha256($previousFiles[$path] ?? null) ? $previousFiles[$path] : null;
            }

            // Freeze what the selection does not watch: a previous entry whose
            // surface is outside the selection (or whose surface cannot be read
            // from its path) is carried into the merged manifest untouched, so
            // deselecting a surface neither drops nor refreshes its hashes.
            if ($recordedSurfaces !== null) {
                foreach ($previousFiles as $path => $hash) {
                    if (array_key_exists($path, $merged)) {
                        continue;
                    }

                    $surface = self::surfaceOf((string) $path);
                    if ($surface === null || ! in_array($surface, $recordedSurfaces, true)) {
                        $merged[$path] = $hash;
                    }
                }
            }

            $normalized = self::normalize($merged);

            $payload = [
                'schema' => self::SCHEMA_VERSION,
                'captured_at' => $now,
                'files' => $normalized['files'],
                'total' => $normalized['total'],
                'truncated' => $normalized['truncated'],
                'cursor' => $cursor,
                'surfaces' => $recordedSurfaces,
            ];

            $signature = self::sign($payload, ($this->salt)());
            if ($signature === null) {
                // Writing an unsigned manifest here would trade the tamper
                // evidence for a manifest that always reads as legacy.
                return false;
            }

            $payload['signature'] = $signature;

            if ((bool) ($this->writeOption)($payload)) {
                return true;
            }

            // update_option() answers false when the stored value is already
            // identical, which is exactly the baseline this capture asked for.
            return self::sameManifest($this->read(), $payload);
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Return the stored manifest only when its shape validates completely, with
     * the trust of its signature reported alongside it. Every malformed or
     * footprint-bounded shape yields null; a manifest that validates but whose
     * signature does not is returned with `trust => tampered`, and a manifest
     * written before signing existed is returned with `trust => legacy`, so a
     * caller can refuse to compare instead of mistaking a rewritten or
     * pre-upgrade manifest for an absent one. A read never writes: no option
     * value is updated or deleted by this method.
     *
     * @return array{schema: int, captured_at: int, files: array<string, string|null>, total: int, truncated: bool, cursor: ?string, surfaces: list<string>|null, trust: 'signed'|'tampered'|'legacy'}|null
     */
    public function read(): ?array
    {
        try {
            $stored = ($this->readOption)();
            if (! is_array($stored)) {
                return null;
            }

            $keys = array_keys($stored);
            $signed = $keys === self::SIGNED_KEYS;
            $legacySigned = $keys === self::LEGACY_SIGNED_KEYS;
            $cursorShape = $keys === self::CURSOR_KEYS;
            $unsigned = $keys === self::UNSIGNED_KEYS;

            if (! $signed && ! $legacySigned && ! $cursorShape && ! $unsigned) {
                return null;
            }

            // A schema-1 manifest predates rotation: no cursor, so the next pass
            // simply starts from the beginning instead of being discarded.
            $allowedSchema = $signed
                ? [self::SCHEMA_VERSION]
                : ($legacySigned ? [4] : ($unsigned ? [1] : [2, 3]));

            if (! in_array($stored['schema'], $allowedSchema, true)) {
                return null;
            }

            if (($cursorShape || $signed || $legacySigned) && $stored['cursor'] !== null && ! self::isSafePath($stored['cursor'])) {
                return null;
            }

            if ($signed && $stored['surfaces'] !== null && self::normalizeSurfaceSelection($stored['surfaces']) === null) {
                return null;
            }

            $capturedAt = $stored['captured_at'];
            if (! is_int($capturedAt) || $capturedAt < 1) {
                return null;
            }

            $files = $stored['files'];
            if (! is_array($files) || count($files) > self::MAX_PATHS) {
                return null;
            }

            $sorted = $files;
            ksort($sorted, SORT_STRING);
            if (array_keys($sorted) !== array_keys($files)) {
                return null;
            }

            // Only the signed and schema-3 manifests record watched-but-not-yet-
            // hashed paths; in any earlier schema a null or malformed hash is
            // tampering.
            foreach ($files as $path => $hash) {
                if (! self::isSafePath($path)) {
                    return null;
                }

                if (in_array($stored['schema'], [3, 4, self::SCHEMA_VERSION], true)) {
                    if ($hash !== null && ! self::isSha256($hash)) {
                        return null;
                    }
                } elseif (! self::isSha256($hash)) {
                    return null;
                }
            }

            $total = $stored['total'];
            $truncated = $stored['truncated'];
            if (! is_int($total) || $total < 0 || ! is_bool($truncated)) {
                return null;
            }

            if ($truncated) {
                // A truncated manifest written under an earlier, smaller cap
                // (e.g. 2000 stored paths of today's 10000) is still a valid
                // bounded record as long as the real total exceeded what was
                // stored; only the mismatch its own writer cannot produce is
                // tampering.
                if ($total <= count($files)) {
                    return null;
                }
            } elseif ($total !== count($files)) {
                return null;
            }

            if ($signed || $legacySigned) {
                $signature = $stored['signature'];
                unset($stored['signature']);

                // A schema-4 signed manifest has no surfaces key, so sign()
                // hashes exactly the message it was originally signed with.
                $expected = self::sign($stored, ($this->salt)());
                $trust = is_string($signature) && $expected !== null && hash_equals($expected, $signature)
                    ? 'signed'
                    : 'tampered';

                $stored['schema'] = self::SCHEMA_VERSION;
                if ($legacySigned) {
                    $stored['surfaces'] = null;
                }
                $stored['trust'] = $trust;

                return $stored;
            }

            $stored['schema'] = self::SCHEMA_VERSION;
            $stored['cursor'] = $cursorShape ? $stored['cursor'] : null;
            $stored['surfaces'] = null;
            $stored['trust'] = 'legacy';

            return $stored;
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Whether the option holds anything at all, valid or not.
     *
     * `read()` answers null both for an absent manifest and for one whose shape
     * cannot be validated. Those are not the same event: an absent manifest is a
     * first install, while a present one that cannot be read is a manifest that
     * was rewritten or corrupted, and a caller that treats the second as the
     * first silently re-seeds over the evidence.
     */
    public function exists(): bool
    {
        try {
            return ($this->readOption)() !== null;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Pure normalizer for the raw path => (hash or null) map: keep only
     * entries with a safe relative path and a value that is either a
     * lowercase hex sha256 or null (a watched path not hashed yet), sort by
     * path, and apply the documented footprint guard. Malformed entries are
     * silently dropped without throwing, never reported as present. Repeated
     * string keys cannot coexist in a PHP array map, so a duplicate path
     * collapses to a single entry by the language itself.
     *
     * @param array<mixed> $files
     * @return array{files: array<string, string|null>, total: int, truncated: bool}
     */
    public static function normalize(array $files): array
    {
        $map = [];
        foreach ($files as $path => $hash) {
            if (! self::isSafePath($path)) {
                continue;
            }

            if ($hash !== null && ! self::isSha256($hash)) {
                continue;
            }

            $map[$path] = $hash;
        }

        ksort($map, SORT_STRING);
        $total = count($map);
        $truncated = $total > self::MAX_PATHS;

        return [
            'files' => array_slice($map, 0, self::MAX_PATHS, true),
            'total' => $total,
            'truncated' => $truncated,
        ];
    }

    /**
     * The exact bytes a signature covers: length-prefixed paths, so no path can
     * be crafted to collide with another field's boundary, and no JSON encoder
     * that would reject a non-UTF-8 filename.
     *
     * @param array{schema: int, captured_at: int, files: array<string, string|null>, total: int, truncated: bool, cursor: ?string, surfaces?: list<string>|null} $payload
     */
    private static function message(array $payload): string
    {
        $parts = [
            'schema:' . $payload['schema'],
            'captured_at:' . $payload['captured_at'],
            'total:' . $payload['total'],
            'truncated:' . ($payload['truncated'] ? '1' : '0'),
            'cursor:' . ($payload['cursor'] === null ? '-' : strlen($payload['cursor']) . ':' . $payload['cursor']),
        ];

        if (array_key_exists('surfaces', $payload)) {
            $surfaces = $payload['surfaces'];
            $parts[] = 'surfaces:' . ($surfaces === null ? '-' : count($surfaces) . ':' . implode(',', $surfaces));
        }

        foreach ($payload['files'] as $path => $hash) {
            $parts[] = strlen($path) . ':' . $path . '=' . ($hash ?? '-');
        }

        return implode("\n", $parts);
    }

    /**
     * The manifest's HMAC, or null when the site's signing key is unusable.
     *
     * The key is the site's `auth` salt, which lives in wp-config.php and not in
     * the database, so a manifest cannot be re-signed by someone who can only
     * write options. On a site whose wp-config.php defines no salts WordPress
     * generates that value and stores it in the database, and the signature then
     * only guards against a rewrite by someone who cannot read the database.
     *
     * @param array{schema: int, captured_at: int, files: array<string, string|null>, total: int, truncated: bool, cursor: ?string} $payload
     */
    private static function sign(array $payload, string $salt): ?string
    {
        if ($salt === '') {
            return null;
        }

        return hash_hmac('sha256', self::message($payload), $salt);
    }

    /**
     * Whether the manifest read back is the one this capture wrote. This replaces
     * a plain array comparison, because read() reports trust and never re-exposes
     * the signature.
     *
     * @param array<string, mixed>|null $stored
     * @param array<string, mixed> $payload
     */
    private static function sameManifest(?array $stored, array $payload): bool
    {
        return $stored !== null
            && $stored['trust'] === 'signed'
            && $stored['schema'] === $payload['schema']
            && $stored['captured_at'] === $payload['captured_at']
            && $stored['files'] === $payload['files']
            && $stored['total'] === $payload['total']
            && $stored['truncated'] === $payload['truncated']
            && $stored['cursor'] === $payload['cursor']
            && $stored['surfaces'] === $payload['surfaces'];
    }

    /**
     * Validate a raw watched-surface list and return it in canonical SURFACES
     * order. Unknown, non-string, duplicated or non-list values yield null so a
     * caller refuses to write them or read them as a valid manifest.
     *
     * @return list<string>|null
     */
    private static function normalizeSurfaceSelection(mixed $surfaces): ?array
    {
        if (! is_array($surfaces) || ! array_is_list($surfaces)) {
            return null;
        }

        $selected = [];
        foreach ($surfaces as $surface) {
            if (! is_string($surface) || ! in_array($surface, FileIntegrityScanner::SURFACES, true) || isset($selected[$surface])) {
                return null;
            }

            $selected[$surface] = true;
        }

        return array_values(array_filter(
            FileIntegrityScanner::SURFACES,
            static fn (string $surface): bool => isset($selected[$surface]),
        ));
    }

    /**
     * The surface of a watched path: everything before its first `/`. A path
     * without a separator has no surface; callers treat it as outside every
     * selection, so it is frozen rather than silently dropped.
     */
    public static function surfaceOf(string $path): ?string
    {
        $position = strpos($path, '/');

        return $position === false ? null : substr($path, 0, $position);
    }

    /**
     * A watched path is a relative, traversable-by-`/`-only path bounded in
     * bytes: no absolute marker, no backslash (Windows or escaped form), no
     * `..` segment or fragment, and no empty string.
     */
    private static function isSafePath(mixed $path): bool
    {
        return is_string($path)
            && $path !== ''
            && strlen($path) <= self::MAX_PATH_BYTES
            && ! str_starts_with($path, '/')
            && ! str_contains($path, '\\')
            && ! str_contains($path, '..');
    }

    /** A stored hash is exactly 64 lowercase hexadecimal characters. */
    private static function isSha256(mixed $hash): bool
    {
        return is_string($hash) && preg_match('/^[0-9a-f]{64}$/D', $hash) === 1;
    }
}
