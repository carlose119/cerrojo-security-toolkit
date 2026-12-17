<?php

declare(strict_types=1);

namespace BastionSecurityWP;

use Closure;
use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use Throwable;

/**
 * Read-only, bounded enumeration and hashing of the executable code surfaces
 * (`plugins`, `mu-plugins`, `themes` and `uploads` under the resolved content
 * directory).
 *
 * This scanner is a tripwire input, not an integrity guarantee: it never
 * writes, moves, deletes, or repairs any file, never reads outside the four
 * surfaces, and never calls a WordPress or PHP global outside an injected
 * default seam. The `uploads` surface is filtered by the same
 * executable-extension list as the code surfaces, so uploaded images,
 * documents and archives are never candidates, never probed for size and
 * never hashed, while a classic shell dropped in `uploads/` is. A file whose
 * hash cannot be read is reported as unverifiable, never as unchanged; the
 * byte budget bounds each cycle (`bytes`, `hashed`, `remaining`,
 * `pass_complete`).
 *
 * Each call is independent: no locks, no resumable state, no cross-request
 * ownership. Rotation is driven by the caller: every call enumerates the
 * complete candidate set, and a caller passing the previous cycle's cursor
 * hashes the next slice; the stored baseline carries that cursor between
 * cycles.
 */
final class FileIntegrityScanner
{
    /** Byte budget for one rotation cycle: hashing cost is bytes, not file count. */
    public const MAX_TOTAL_BYTES = 268435456;
    /** Hashing is skipped for any candidate reported larger than this, so one outsized file cannot dominate a cycle. */
    public const MAX_FILE_BYTES = 8388608;
    /** @var list<string> */
    public const SURFACES = ['plugins', 'mu-plugins', 'themes', 'uploads'];
    /** The stored watched-surface selection: a subset of SURFACES; absent or unusable reads as every surface. */
    public const SURFACES_OPTION_NAME = 'bastion_security_wp_file_integrity_surfaces';
    /**
     * File extensions that can decide what the server executes in a directory.
     * The `php*` family and `inc` are PHP source; `pht`, `phtm` and `phps` are
     * PHP-executable on common Apache configurations; `phar` is an archive PHP
     * can load and execute; `htaccess` and `ini` are the per-directory files that
     * decide whether a file runs at all (an `auto_prepend_file` backdoor needs
     * no `.php` of its own). A script or asset the server serves as data — `js`,
     * `css`, `svg` — is deliberately outside this list: watching them would spend
     * the byte budget on files that change with every plugin update. The same
     * list applies to `uploads`, so an uploaded `.jpg`, `.png`, `.txt` or `.zip`
     * is never a candidate while an uploaded `.php` or `.htaccess` is.
     *
     * @var list<string>
     */
    public const EXTENSIONS = ['php', 'phtml', 'php5', 'php7', 'php8', 'pht', 'phtm', 'phps', 'phar', 'inc', 'htaccess', 'ini'];

    /**
     * Directory names that may be a version-control checkout, with the file each
     * one leaves at its root. A directory is skipped only when one of these
     * markers is present, so the exclusion covers a real checkout and nothing
     * else: naming a folder `.git` is not enough to hide a file from the walk.
     *
     * @var array<string, non-empty-list<string>>
     */
    private const VERSION_CONTROL_MARKERS = [
        '.git' => ['HEAD'],
        '.svn' => ['wc.db', 'entries'],
        '.hg' => ['requires'],
        '.bzr' => ['branch'],
    ];

    private Closure $contentDir;
    private Closure $walker;
    private Closure $hasher;
    private Closure $sizeOf;
    private Closure $exists;

    public function __construct(
        ?callable $contentDir = null,
        ?callable $walker = null,
        ?callable $hasher = null,
        ?callable $sizeOf = null,
        ?callable $exists = null,
    ) {
        $this->contentDir = Closure::fromCallable($contentDir ?? static fn (): string => \defined('WP_CONTENT_DIR') ? (string) \constant('WP_CONTENT_DIR') : '');
        $this->walker = Closure::fromCallable($walker ?? self::walk(...));
        $this->hasher = Closure::fromCallable($hasher ?? static fn (string $path): string|false => \hash_file('sha256', $path));
        $this->sizeOf = Closure::fromCallable($sizeOf ?? static fn (string $path): int|false => \filesize($path));
        $this->exists = Closure::fromCallable($exists ?? static fn (string $path): bool => \file_exists($path));
    }

    /**
     * One bounded, independent rotation cycle over the four surfaces.
     * The complete candidate set is enumerated first (that walk needs no
     * hashing), then content hashing rotates: it starts at the first key after
     * `$cursor` — the path the previous cycle hashed last, as stored in the
     * baseline — wraps to the first key at the end of the sorted list, and
     * stops when the byte budget is exhausted or every candidate has been
     * visited once.
     *
     * A candidate that fails the size probe, the existence probe, or whose
     * hash is not 64 lowercase hex characters is reported as unreadable; a
     * candidate above MAX_FILE_BYTES is reported as skipped. Both were
     * visited: the rotation continues after them, so their unverifiable state
     * is never silently retried forever. The pass stops before the first
     * candidate whose bytes would exceed the remaining budget — that candidate
     * is NOT visited, so the next cycle resumes exactly after the last visited
     * key without a gap.
     *
     * A surface that does not exist is reported as absent (`exists` false),
     * never as one that exists and yielded no watched file: only the latter
     * can prove that its watched paths are really gone. A surface that is
     * missing or unreadable contributes nothing instead of failing; the walk
     * order and the returned maps are deterministic (sorted by relative
     * path), so two scans of the same tree yield the same arrays.
     *
     * @param string|null $cursor the last path hashed by the previous cycle, or null for a fresh pass from the first key
     * @param list<string>|null $surfaces the watched-surface selection; null keeps every surface so existing callers are unchanged, and a selection with no valid surface enumerates nothing
     * @return array{files: array<string, string>, paths: list<string>, total: int, hashed: int, remaining: int, pass_complete: bool, next_cursor: ?string, bytes: int, unreadable: list<string>, skipped: list<string>, failed_surfaces: list<string>, surfaces: array<string, array{total: int, hashed: int, exists: bool}>}
     *         `files` maps relative path (surface/rest/of/path.php, forward
     *         slashes, no leading slash) to lowercase SHA-256 and holds only
     *         what was hashed this cycle; `paths` is the complete, sorted
     *         candidate list of every surface; `total` is the real count of
     *         candidates that matched the executable-surface and extension
     *         filters (size-skipped and unverifiable candidates are still
     *         candidates); `remaining` is the count of candidates not visited
     *         this cycle, so `pass_complete` is true only when every candidate
     *         was visited once; `next_cursor` names the last visited key, null
     *         when nothing was visited; `bytes` is the number of bytes hashed
     *         this cycle; `unreadable` lists every candidate whose size or
     *         hash could not be verified; `skipped` lists every candidate
     *         excluded by the per-file size bound; `failed_surfaces` names a
     *         surface whose directory could not be enumerated at all, which
     *         makes the capture partial and never a clean comparison. All
     *         lists and the path map are sorted.
     */
    public function scan(?string $cursor = null, ?array $surfaces = null): array
    {
        try {
            $enumerated = $this->enumerate($surfaces);
            if ($enumerated === null) {
                return self::empty();
            }

            $keys = array_map('strval', array_keys($enumerated['paths']));
            $total = count($keys);

            $files = [];
            $unreadable = [];
            $skipped = [];
            $bytes = 0;
            $lastKey = null;

            $surfaceProgress = [];
            foreach ($enumerated['surfaces'] as $surface => $enumeratedSurface) {
                $surfaceProgress[(string) $surface] = [
                    'total' => $enumeratedSurface['total'],
                    'hashed' => 0,
                    'exists' => (bool) ($enumeratedSurface['exists'] ?? false),
                ];
            }

            $start = 0;
            if ($cursor !== null && $total > 0) {
                $position = array_search($cursor, $keys, true);
                if ($position !== false) {
                    // The first key strictly greater than the cursor is the
                    // next entry of the sorted list; past the last entry the
                    // rotation wraps to the first key.
                    $start = ((int) $position + 1) % $total;
                }
            }

            for ($offset = 0; $offset < $total; ++$offset) {
                $key = $keys[($start + $offset) % $total];
                $path = $enumerated['paths'][$key];
                $surface = (string) substr($key, 0, (int) strpos($key, '/'));

                $size = ($this->sizeOf)($path);
                if (! is_int($size) || $size < 0) {
                    $unreadable[] = $key;
                } elseif ($size > self::MAX_FILE_BYTES) {
                    $skipped[] = $key;
                } elseif ($bytes + $size > self::MAX_TOTAL_BYTES) {
                    // The byte budget is exhausted. The candidate stays
                    // unvisited so the next cycle resumes exactly after the
                    // last visited key.
                    break;
                } else {
                    if (! (bool) ($this->exists)($path)) {
                        $unreadable[] = $key;
                    } else {
                        $hash = ($this->hasher)($path);
                        if (! is_string($hash) || preg_match('/^[0-9a-f]{64}$/D', $hash) !== 1) {
                            $unreadable[] = $key;
                        } else {
                            $files[$key] = $hash;
                            $bytes += $size;
                            ++$surfaceProgress[$surface]['hashed'];
                        }
                    }
                }

                // Only a processed candidate counts as visited and advances the
                // rotation cursor.
                $lastKey = $key;
            }

            ksort($files, SORT_STRING);
            sort($skipped, SORT_STRING);
            sort($unreadable, SORT_STRING);

            $remaining = $total - (count($files) + count($unreadable) + count($skipped));

            return [
                'files' => $files,
                'paths' => $keys,
                'total' => $total,
                'hashed' => count($files),
                'remaining' => $remaining,
                'pass_complete' => $remaining === 0,
                'next_cursor' => $lastKey,
                'bytes' => $bytes,
                'unreadable' => $unreadable,
                'skipped' => $skipped,
                'failed_surfaces' => $enumerated['failed_surfaces'],
                'surfaces' => $surfaceProgress,
            ];
        } catch (Throwable) {
            return self::empty();
        }
    }

    /**
     * Every candidate path under the selected surfaces, without hashing any of
     * them. The walk is cheap, so a cycle can always know the complete set of
     * watched paths and report additions and removals immediately, whatever
     * slice of the contents it happens to hash this time. With no selection
     * every surface is walked, exactly as every caller without a stored
     * selection saw.
     *
     * @param list<string>|null $surfaces the watched-surface selection; null keeps every surface
     * @return array{paths: array<string, string>, total: int, surfaces: array<string, array{total: int, exists: bool}>, failed_surfaces: list<string>}|null
     */
    public function enumerate(?array $surfaces = null): ?array
    {
        try {
            $active = $surfaces === null ? self::SURFACES : (self::normalizeSurfaces($surfaces) ?? []);
            $root = rtrim((string) ($this->contentDir)(), "/\\");
            if ($root === '') {
                $empty = ['paths' => [], 'total' => 0, 'surfaces' => [], 'failed_surfaces' => []];
                foreach ($active as $surface) {
                    $empty['surfaces'][$surface] = ['total' => 0, 'exists' => false];
                }

                return $empty;
            }

            $paths = [];
            $surfacesProgress = [];
            $failedSurfaces = [];

            foreach ($active as $surface) {
                $surfaceDir = $root . DIRECTORY_SEPARATOR . $surface;
                // Presence is reported per surface, so a caller can distinguish
                // "absent" from "exists and yielded no watched file" (S12).
                $surfacesProgress[$surface] = ['total' => 0, 'exists' => (bool) ($this->exists)($surfaceDir)];

                if (! $surfacesProgress[$surface]['exists']) {
                    continue;
                }

                try {
                    $walked = array_values(($this->walker)($surfaceDir));
                } catch (Throwable) {
                    $failedSurfaces[] = $surface;
                    continue;
                }

                foreach ($walked as $path) {
                    if (! is_string($path) || $path === '') {
                        continue;
                    }

                    if (! self::hasWatchedExtension($path, $surface === 'uploads')) {
                        continue;
                    }

                    $relative = self::relativeTo($path, $surfaceDir);
                    if ($relative === null) {
                        continue;
                    }

                    ++$surfacesProgress[$surface]['total'];
                    $paths[$surface . '/' . $relative] = (string) $path;
                }
            }

            ksort($paths, SORT_STRING);

            return ['paths' => $paths, 'total' => count($paths), 'surfaces' => $surfacesProgress, 'failed_surfaces' => $failedSurfaces];
        } catch (Throwable) {
            return null;
        }
    }

    /** @return array{files: array<string, string>, paths: list<string>, total: int, hashed: int, remaining: int, pass_complete: bool, next_cursor: ?string, bytes: int, unreadable: list<string>, skipped: list<string>, failed_surfaces: list<string>, surfaces: array<string, array{total: int, hashed: int, exists: bool}>} */
    private static function empty(): array
    {
        return [
            'files' => [],
            'paths' => [],
            'total' => 0,
            'hashed' => 0,
            'remaining' => 0,
            'pass_complete' => true,
            'next_cursor' => null,
            'bytes' => 0,
            'unreadable' => [],
            'skipped' => [],
            'failed_surfaces' => [],
            'surfaces' => [],
        ];
    }

    /**
     * Normalize a raw watched-surface value into the canonical ordered subset of
     * SURFACES it names: unknown or non-string names are dropped, duplicates
     * collapse. It returns null when no valid surface remains, and the caller
     * decides what null means: a stored option that yields null reads as the
     * default of every surface, while a save that yields null is refused,
     * because a selection must keep at least one surface.
     *
     * @return list<string>|null
     */
    public static function normalizeSurfaces(mixed $raw): ?array
    {
        if (! is_array($raw)) {
            return null;
        }

        $selected = [];
        foreach ($raw as $name) {
            if (is_string($name) && in_array($name, self::SURFACES, true)) {
                $selected[$name] = true;
            }
        }

        if ($selected === []) {
            return null;
        }

        return array_values(array_filter(self::SURFACES, static fn (string $surface): bool => isset($selected[$surface])));
    }

    /**
     * Whether a path carries one of the extensions that can decide what the
     * server executes in its directory. This is the one extension filter: the
     * default walker applies it while enumerating and enumerate() applies it
     * again to every walked path, whatever walker produced it. On the uploads
     * surface a double-extension name (an inner dot-separated segment in
     * EXTENSIONS before the final extension, such as shell.php.jpg) is also
     * watched, while the other surfaces keep last-extension matching only.
     */
    private static function hasWatchedExtension(string $path, bool $uploads = false): bool
    {
        $basename = basename(str_replace('\\', '/', $path));
        if (in_array(strtolower(pathinfo($basename, PATHINFO_EXTENSION)), self::EXTENSIONS, true)) {
            return true;
        }

        if (! $uploads) {
            return false;
        }

        $segments = explode('.', $basename);
        $count = count($segments);
        if ($count < 3) {
            return false;
        }

        for ($index = 1; $index < $count - 1; ++$index) {
            if (in_array(strtolower($segments[$index]), self::EXTENSIONS, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Reduce an absolute walked path under `$directory` to a
     * directory-rooted relative path with forward slashes and no leading
     * separator. Anything that does not actually live under `$directory`
     * (a seam yielding an outside path) is dropped.
     */
    private static function relativeTo(string $path, string $directory): ?string
    {
        // Compare separator-agnostically: a walker may legitimately hand back
        // either slash, and mixing them must not make a watched file invisible.
        $normalizedPath = str_replace('\\', '/', $path);
        $normalizedDirectory = rtrim(str_replace('\\', '/', $directory), '/');

        if (! str_starts_with($normalizedPath, $normalizedDirectory . '/')) {
            return null;
        }

        $relative = substr($normalizedPath, strlen($normalizedDirectory) + 1);

        // A prefix test alone would accept a walked path that climbs back out with
        // `..` segments. Every segment has to be a real name for the path to be
        // inside the surface it claims.
        foreach (explode('/', $relative) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return null;
            }
        }

        return $relative;
    }

    /**
     * Recursive default walker: leaf regular-file paths under `$directory`
     * filtered to the watched executable extensions, sorted, so the enumeration
     * is deterministic regardless of the order the filesystem reports. A missing
     * directory yields an empty list.
     *
     * The extension filter runs inside the recursion filter, on regular files,
     * so an `uploads` tree of images, documents and archives is never
     * materialized as a candidate list: those files never reach enumeration,
     * never cost a size probe and never cost a hash. Directories are still
     * traversed whatever their name, and enumerate() keeps its own extension
     * check as the authoritative one for any injected walker.
     *
     * A version-control checkout is never entered, and only a checkout is
     * skipped: the directory has to carry the marker file its tool writes at the
     * root (`.git/HEAD`, `.svn/wc.db`, `.hg/requires`, `.bzr/branch`). The reason
     * is measured, not theoretical: a `.git` inside a watched surface holds full
     * copies of installed code (frozen review snapshots, staged trees), and
     * walking them reports hundreds of files that were never installed and burns
     * the file bound before the real surfaces are reached. A checkout object
     * store is also unreachable by a `require` and by WordPress loading, so
     * nothing executable is lost by skipping it.
     *
     * Every other hidden directory is walked, because it is still an installed
     * path: a payload dropped in `uploads/.cache/shell.php` is code the site can
     * serve, and skipping it by name alone was a silent blind spot. The
     * remaining limit is stated: a directory that both carries the marker and
     * holds a payload is not enumerated.
     *
     * @return list<string>
     */
    private static function walk(string $directory): array
    {
        if (! is_dir($directory)) {
            return [];
        }

        $uploads = strtolower(basename(str_replace('\\', '/', $directory))) === 'uploads';

        $paths = [];
        $iterator = new RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS),
                static fn (\SplFileInfo $item): bool => $item->isDir()
                    ? ! self::isVersionControlCheckout($item->getPathname(), $item->getFilename())
                    : self::hasWatchedExtension($item->getFilename(), $uploads),
            ),
        );
        foreach ($iterator as $item) {
            if ($item->isFile()) {
                $paths[] = $item->getPathname();
            }
        }

        sort($paths, SORT_STRING);

        return $paths;
    }

    /**
     * Whether a directory proves it is a version-control checkout by carrying the
     * marker file its tool writes at the root. A directory named like one but
     * without the marker is an ordinary directory and is walked.
     */
    private static function isVersionControlCheckout(string $path, string $name): bool
    {
        foreach (self::VERSION_CONTROL_MARKERS[$name] ?? [] as $marker) {
            if (is_file($path . '/' . $marker)) {
                return true;
            }
        }

        return false;
    }
}
