<?php

declare(strict_types=1);

namespace {
    if (! function_exists('apply_filters')) {
        function apply_filters(string $hook, mixed $value, mixed ...$args): mixed
        {
            $GLOBALS['bastion_test_filters'][] = ['hook' => $hook, 'value' => $value, 'args' => $args];
            if (array_key_exists('bastion_test_filter_return', $GLOBALS)) {
                return $GLOBALS['bastion_test_filter_return'];
            }

            return $value;
        }
    }
}

namespace BastionSecurityWP\Tests\Unit {

use BastionSecurityWP\Security\ExposedFileReport;
use BastionSecurityWP\SiteHealthDiagnostics;
use PHPUnit\Framework\TestCase;

/**
 * The exposed file check engine: loopback probes against the site's own URLs,
 * closed signatures over the first 4 KB, a 20 s run budget, one stored
 * snapshot and no secret ever leaving the classifier.
 */
final class ExposedFileReportTest extends TestCase
{
    private const NOW = 1_700_000_000;

    /** @var array<string, mixed> */
    private array $store = [];

    /** @var list<array{url: string, args: array<string, mixed>}> */
    private array $calls = [];

    protected function tearDown(): void
    {
        $this->store = [];
        $this->calls = [];
        unset($GLOBALS['bastion_kv_option_writes'], $GLOBALS['bastion_test_filters'], $GLOBALS['bastion_test_filter_return']);
    }

    public function testProbeSetUsesOwnSiteUrlsBoundedTransportArgumentsGenericAgentAndNoCookies(): void
    {
        $h = $this->make();
        $status = $h['report']->run();

        self::assertSame(ExposedFileReport::RUN_CHECKED, $status, 'Every 404 answer leaves every probe not exposed, so the run is checked.');
        $urls = array_column($this->calls, 'url');
        self::assertCount(15, $urls);
        self::assertMatchesRegularExpression('~^https://example\.test/cerrojo-missing-[0-9a-f]+$~', $urls[0], 'The control request uses an unpredictable path with no extension.');
        self::assertSame(
            [
                'https://example.test/wp-content/debug.log',
                'https://example.test/.env',
                'https://example.test/wp-config.php.bak',
                'https://example.test/wp-config.php.old',
                'https://example.test/wp-config.php.orig',
                'https://example.test/wp-config.php.save',
                'https://example.test/wp-config.php.txt',
                'https://example.test/wp-config.php~',
                'https://example.test/.git/HEAD',
                'https://example.test/wp-content/uploads/',
                'https://example.test/wp-json/wp/v2/users?_fields=slug&per_page=100',
                'https://example.test/?author=1',
                'https://example.test/?author=2',
                'https://example.test/?author=3',
            ],
            array_slice($urls, 1),
        );

        foreach ($this->calls as $call) {
            self::assertSame(['timeout', 'sslverify', 'redirection', 'user-agent', 'cookies', 'limit_response_size', 'headers'], array_keys($call['args']));
            self::assertSame(5, $call['args']['timeout']);
            self::assertSame(0, $call['args']['redirection']);
            self::assertSame('Cerrojo-Security-Toolkit/9.9.9', $call['args']['user-agent']);
            self::assertSame([], $call['args']['cookies']);
            self::assertSame(str_contains($call['url'], '?author=') ? 65536 : 4096, $call['args']['limit_response_size']);
            self::assertTrue($call['args']['sslverify']);
            $isFileProbe = self::isControlUrl($call['url'])
                || str_ends_with($call['url'], '/debug.log')
                || str_contains($call['url'], '/' . chr(46) . 'env')
                || str_contains($call['url'], '/wp-config.php')
                || str_ends_with($call['url'], '/.git/HEAD');
            self::assertSame($isFileProbe ? ['Range' => 'bytes=0-4095', 'Accept-Encoding' => 'identity'] : [], $call['args']['headers'], $call['url']);
        }
        self::assertSame(ExposedFileReport::PROBE_KEYS, array_column($h['report']->lastSnapshot()['probes'], 'key'));
        self::assertSame(['schema', 'checked_at', 'requests', 'probes'], array_keys($h['report']->lastSnapshot()));
    }

    public function testLoopbackSslVerificationComesFromTheLocalFilter(): void
    {
        $h = $this->make();
        $h['control']->sslVerify = false;
        $h['report']->run();

        self::assertCount(15, $this->calls);
        foreach ($this->calls as $call) {
            self::assertFalse($call['args']['sslverify'], 'The https_local_ssl_verify result must reach every loopback request.');
        }
    }

    public function testDefaultLocalSslVerificationUsesTheWordPressFalseDefaultAndTheUrl(): void
    {
        unset($GLOBALS['bastion_test_filters']);
        $store = [];
        $report = new ExposedFileReport(
            httpGet: static fn (string $url, array $args): mixed => self::resp(404, ''),
            homeUrl: static fn (string $path = ''): string => 'https://example.test' . $path,
            contentUrl: static fn (string $path = ''): string => 'https://example.test/wp-content/' . ltrim($path, '/'),
            restUrl: static fn (string $path = ''): string => 'https://example.test/wp-json/' . ltrim($path, '/'),
            uploadsUrl: static fn (): string => 'https://example.test/wp-content/uploads',
            clock: static fn (): int => self::NOW,
            readOption: static function () use (&$store): mixed { return $store[ExposedFileReport::SNAPSHOT_OPTION_NAME] ?? null; },
            writeOption: static function (array $value) use (&$store): bool { $store[ExposedFileReport::SNAPSHOT_OPTION_NAME] = $value; return true; },
            pluginVersion: static fn (): string => '9.9.9',
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );
        $report->run();
        $filters = $GLOBALS['bastion_test_filters'] ?? [];
        self::assertNotEmpty($filters);
        self::assertSame('https_local_ssl_verify', $filters[0]['hook']);
        self::assertFalse($filters[0]['value'], 'WordPress loopback callers pass false as the https_local_ssl_verify default.');
        self::assertMatchesRegularExpression('~^https://example\.test/cerrojo-missing-[0-9a-f]+$~', $filters[0]['args'][0]);

        $calls = [];
        $report2 = new ExposedFileReport(
            httpGet: static function (string $url, array $args) use (&$calls): mixed { $calls[] = $args; return self::resp(404, ''); },
            homeUrl: static fn (string $path = ''): string => 'https://example.test' . $path,
            contentUrl: static fn (string $path = ''): string => 'https://example.test/wp-content/' . ltrim($path, '/'),
            restUrl: static fn (string $path = ''): string => 'https://example.test/wp-json/' . ltrim($path, '/'),
            uploadsUrl: static fn (): string => 'https://example.test/wp-content/uploads',
            clock: static fn (): int => self::NOW,
            readOption: static fn (): mixed => null,
            writeOption: static fn (array $value): bool => true,
            pluginVersion: static fn (): string => '9.9.9',
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );
        $GLOBALS['bastion_test_filter_return'] = true;
        $report2->run();
        self::assertTrue($calls[0]['sslverify'], 'A filter returning true overrides the local default.');
    }

    public function testSubdirectoryInstallCustomContentAndUploadsPlainPermalinksAndCustomRestUrlAreUsed(): void
    {
        $h = $this->make();
        $h['control']->home = 'https://example.test/blog';
        $h['control']->site = 'https://example.test';
        $h['control']->content = 'https://example.test/content';
        $h['control']->uploads = 'https://example.test/media';
        $h['control']->rest = 'https://example.test/blog/index.php?rest_route=/';

        $h['report']->run();

        $urls = array_column($this->calls, 'url');
        self::assertContains('https://example.test/content/debug.log', $urls);
        self::assertContains('https://example.test/blog/.env', $urls);
        self::assertContains('https://example.test/blog/wp-config.php.bak', $urls);
        self::assertContains('https://example.test/blog/.git/HEAD', $urls);
        self::assertContains('https://example.test/media/', $urls);
        self::assertContains('https://example.test/blog/index.php?rest_route=/wp/v2/users&_fields=slug&per_page=100', $urls);
        self::assertContains('https://example.test/blog/?author=1', $urls);
        self::assertContains('https://example.test/blog/?author=2', $urls);
        self::assertContains('https://example.test/blog/?author=3', $urls);
    }

    public function testDebugLogSignatureAcceptsPhpLogLinesTruncatedBodiesAndCrlf(): void
    {
        foreach ([
            'fatal' => "[24-Dec-2026 10:00:00 UTC] PHP Fatal error: Uncaught Exception\n",
            'warning' => "PHP Warning: something\n",
            'notice' => "PHP Notice: something\n",
            'deprecated' => "PHP Deprecated: something\n",
            'parse' => "PHP Parse error: syntax\n",
            'recoverable' => "PHP Recoverable fatal error: Object of class X could not be converted\n",
            'core warning' => "PHP Core Warning: something\n",
            'bom log' => "\xEF\xBB\xBF[24-Dec-2026 10:00:00 UTC] PHP Fatal error: bom\n",
            'quotes html tag' => "PHP Warning: saw <html > Whittaker in template\n",
            'undated' => "PHP Fatal error: Uncaught Error: boom in /var/www/index.php:12\nStack trace:\n#0 /var/www/wp-includes/class.php(44): foo()\n#1 {main}\n",
            'stack frame' => "#0 /var/www/wp-content/plugins/x/x.php(12): handle()\n",
            'stack trace header' => "Stack trace:\n",
            'dated' => "[01-Jan-2026 00:00:00] started\r\n",
            'truncated' => str_repeat("filler line\n", 10) . "PHP Warning: in the prefix\n" . str_repeat('x', 20000),
        ] as $label => $body) {
            $h = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, $body))]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG);
            self::assertSame('exposed', $probe['status'], $label);
            self::assertSame(200, $probe['http_code'], $label);
        }
        // Content type is irrelevant; content decides what a body is.
        $h = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, "PHP Warning: served as html\n", ['Content-Type' => 'text/html']))]);
        $h['report']->run();
        self::assertSame('exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status']);

        foreach ([
            'html' => '<!DOCTYPE html><html><body>PHP Warning: quoted in html</body></html>',
            'html content type' => "<html><body>\nPHP Warning: quoted\n</body></html>",
            'empty' => '',
            'plain text' => "just a line\n",
            'bad date' => "[2026-12-24] not a PHP log\n",
            'prose' => "This article explains PHP Warning: inside a sentence\n",
            'stack prose' => "The Stack trace: was reported by a user\n",
        ] as $label => $body) {
            $h = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, $body, ['Content-Type' => 'text/html']))]);
            $h['report']->run();
            self::assertSame('not_exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status'], $label);
        }
    }

    public function testDebugLogSignatureWorksWithARealHugeTruncatedResponseAndCrlf(): void
    {
        $huge = "PHP Warning: near the start\r\n" . str_repeat("line\r\n", 500) . str_repeat("tail\r\n", 100000);
        $h = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, $huge))]);

        $h['report']->run();

        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertSame('exposed', $probe['status']);
        $stored = serialize($h['report']->lastSnapshot());
        self::assertLessThan(10000, strlen($stored), 'Only metadata is stored, never the huge body.');
    }

    public function testEnvSignatureRequiresALetterEqualsLineInANonHtmlTwoHundredAnswer(): void
    {
        foreach ([
            'simple' => "APP_KEY=secret\n",
            'crlf' => "APP_NAME=site\r\nDB_HOST=localhost\r\n",
            'truncated' => "APP_KEY=CANARY_SECRET_" . str_repeat('z', 9000),
            'underscore line' => "SOME_VAR_2=value\n",
            'export uppercase' => "export APP_KEY=secret\n",
            'export lowercase' => "export app_key=secret\n",
            'lowercase' => "app_key=secret\n",
            'mixed case' => "App_Key=secret\n",
            'spaces' => "APP_KEY = secret\n",
            'indented' => "  APP_KEY=secret\n\tDB_HOST = localhost\n",
            'bom' => "\xEF\xBB\xBFAPP_KEY=secret\n",
            'comment then env' => "# generated\nAPP_KEY=secret\n",
        ] as $label => $body) {
            $h = $this->make(['http' => self::only('https://example.test/.env', self::resp(200, $body, ['Content-Type' => 'text/plain']))]);
            $h['report']->run();
            self::assertSame('exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE)['status'], $label);
        }

        $h = $this->make(['http' => self::only('https://example.test/.env', self::resp(200, "APP_KEY=served-as-html\n", ['Content-Type' => 'text/html']))]);
        $h['report']->run();
        self::assertSame('exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE)['status'], 'Content type does not make a real .env file HTML.');

        foreach ([
            'comments only' => [self::resp(200, "# comment\r\n  # another\n\n", ['Content-Type' => 'text/plain']), 'unverified', 'comments'],
            'bom comments only' => [self::resp(200, "\xEF\xBB\xBF# only a comment\n", ['Content-Type' => 'text/plain']), 'unverified', 'comments'],
        ] as $label => [$response, $expected, $reason]) {
            $h = $this->make(['http' => self::only('https://example.test/.env', $response)]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
            self::assertSame($expected, $probe['status'], $label);
            self::assertSame($reason, $probe['reason'], $label);
        }

        foreach ([
            'html body' => [self::resp(200, "<!DOCTYPE html><html>\nAPP_KEY=secret\n</html>", ['Content-Type' => 'text/html; charset=UTF-8']), 'html body'],
            'blog quoting env' => [self::resp(200, "<!DOCTYPE html><html><body><article><h1>How to configure a site</h1><pre>APP_KEY=secret\nDB_HOST=localhost</pre></article></body></html>", ['Content-Type' => 'text/html']), 'blog quote'],
            'soft 404' => [self::resp(200, "<!DOCTYPE html><html><body><h1>Page not found</h1><p>APP_KEY=secret</p></body></html>", ['Content-Type' => 'text/html']), 'soft404'],
            'empty' => [self::resp(200, '', ['Content-Type' => 'text/plain']), 'empty'],
            '403' => [self::resp(403, "APP_KEY=secret\n"), '403'],
            '404' => [self::resp(404, "APP_KEY=secret\n"), '404'],
            '410' => [self::resp(410, "APP_KEY=secret\n"), '410'],
        ] as $label => [$response, $message]) {
            $h = $this->make(['http' => self::only('https://example.test/.env', $response)]);
            $h['report']->run();
            self::assertSame('not_exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE)['status'], $message);
        }
    }

    public function testWpConfigBackupsExposeEveryMatchingSuffixAndEmptyPhpExecutedAnswersAreNotExposed(): void
    {
        $base = 'https://example.test/wp-config.php';
        $responses = [
            $base . '.bak' => self::resp(200, "<?php\ndefine('DB_NAME', 'wordpress');\nDB_PASSWORD='CANARY_DB_SECRET';\n"),
            $base . '~' => self::resp(200, "DB_PASSWORD='CANARY_OTHER';\n"),
        ];
        $h = $this->make(['http' => self::responsesOr404($responses)]);
        $h['report']->run();

        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('exposed', $probe['status']);
        self::assertSame(['.bak', '~'], $probe['suffixes']);
        self::assertSame(200, $probe['http_code']);
        self::assertCount(6, array_filter($this->calls, static fn (array $call): bool => str_starts_with($call['url'], $base)), 'All six suffixes are requested.');

        foreach (['.bak', '.old', '.orig', '.save', '.txt', '~'] as $suffix) {
            $h = $this->make(['http' => self::only($base . $suffix, self::resp(200, ''))]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
            self::assertSame('not_exposed', $probe['status'], 'Empty 200 for a PHP-executed backup ' . $suffix . ' is not exposed.');
            self::assertSame([], $probe['suffixes']);
            self::assertSame([], $probe['unchecked_suffixes']);
        }
    }

    public function testWpConfigStockSampleWithInventedValuesIsExposedButHtmlProseIsNot(): void
    {
        $sample = <<<'PHP'
<?php
/**
 * The base configuration for WordPress
 */
// ** Database settings - You can get this info from your web host ** //
/** The name of the database for WordPress */
define( 'DB_NAME', 'invented_db_name' );
/** Database username */
define( 'DB_USER', 'invented_user' );
/** Database password */
define( 'DB_PASSWORD', 'invented_password' );
/** Database hostname */
define( 'DB_HOST', 'localhost' );
/** Database charset to use in creating database tables. */
define( 'DB_CHARSET', 'utf8mb4' );
$table_prefix = 'wp_';
PHP;
        $base = 'https://example.test/wp-config.php';
        $h = $this->make(['http' => self::responsesOr404([$base . '.bak' => self::resp(200, $sample, ['Content-Type' => 'text/plain'])])]);
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('exposed', $probe['status']);
        self::assertSame(['.bak'], $probe['suffixes']);
        self::assertSame([], $probe['unchecked_suffixes']);

        $blog = '<!DOCTYPE html><html><body><article><h1>Hardening WordPress</h1><pre>define(\'DB_NAME\', \'example\'); define(\'DB_PASSWORD\', \'secret\');</pre></article></body></html>';
        $h = $this->make(['http' => static fn (string $url, array $args): mixed => str_contains($url, '/wp/v2/users') ? self::resp(200, '[]', ['Content-Type' => 'application/json']) : self::resp(200, $blog, ['Content-Type' => 'text/html'])]);
        $h['report']->run();
        self::assertSame('not_exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP)['status']);
    }

    public function testWpConfigPartialResultKeepsExposedAndUncheckedSuffixesAndMakesTheRunPartial(): void
    {
        $base = 'https://example.test/wp-config.php';
        $h = $this->make(['http' => static function (string $url, array $args) use ($base): mixed {
            if ($url === $base . '.bak') {
                return self::resp(200, "define('DB_NAME', 'wordpress');\n");
            }
            if ($url === $base . '.old') {
                return self::resp(429, 'Too Many Requests');
            }
            if ($url === $base . '.orig') {
                return self::resp(503, 'Unavailable');
            }

            return self::resp(404, '');
        }]);
        $status = $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $status);
        self::assertSame('exposed', $probe['status']);
        self::assertSame(['.bak'], $probe['suffixes']);
        self::assertSame(['.old', '.orig'], $probe['unchecked_suffixes']);
    }

    public function testWpConfigPhpSourceIsExposedWithoutDbTagsAndPartialResponseKeepsRealHttpCode(): void
    {
        $base = 'https://example.test/wp-config.php';
        $phpSource = "<?php\n" . str_repeat("// filler outside the first 4 KB\n", 300) . "\ndefine('DB_NAME', 'late');\n";
        $h = $this->make(['http' => self::responsesOr404([$base . '.bak' => self::resp(200, $phpSource, ['Content-Type' => 'text/html'])])]);
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('exposed', $probe['status'], 'A wp-config backup starting with <?php is source code even without DB_ tags in the first 4 KB.');
        self::assertSame(['.bak'], $probe['suffixes']);

        $throttled = $this->make(['http' => static fn (string $url, array $args): mixed => self::resp(429, 'Too Many Requests')]);
        $throttled['report']->run();
        $probe = self::probe($throttled['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('unverified', $probe['status']);
        self::assertSame(429, $probe['http_code'], 'The wp-config row shows the real HTTP code.');

        $emptyPartial = $this->make(['http' => static fn (string $url, array $args): mixed => str_contains($url, '/wp-config.php') ? self::resp(206, '', ['Content-Range' => 'bytes 0-0/999']) : self::resp(404, '')]);
        $emptyPartial['report']->run();
        $probe = self::probe($emptyPartial['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('unverified', $probe['status']);
        self::assertSame('empty_partial', $probe['reason']);
    }

    public function testGitSignaturesAcceptRefAndDetachedHashesAndRejectHtml(): void
    {
        foreach ([
            'ref' => "ref: refs/heads/main\r\n",
            'sha1' => str_repeat('a1B2', 10) . "\n",
            'sha256' => str_repeat('0123456789abcdef', 4) . "\r\n",
        ] as $label => $body) {
            $git = $this->make(['http' => self::only('https://example.test/.git/HEAD', self::resp(200, $body, ['Content-Type' => 'text/plain']))]);
            $git['report']->run();
            self::assertSame('exposed', self::probe($git['report']->lastSnapshot(), ExposedFileReport::PROBE_GIT_REPOSITORY)['status'], $label);
        }
        foreach ([
            'short hash' => str_repeat('a', 39) . "\n",
            'long hash' => str_repeat('a', 65) . "\n",
            'non hex' => str_repeat('g', 40) . "\n",
            'html prose' => '<!DOCTYPE html><html><body>ref: refs/heads/main ' . str_repeat('a', 40) . '</body></html>',
            'hash with prose' => str_repeat('a', 40) . " trailing prose\n",
        ] as $label => $body) {
            $git = $this->make(['http' => self::only('https://example.test/.git/HEAD', self::resp(200, $body, ['Content-Type' => 'text/plain']))]);
            $git['report']->run();
            self::assertSame('not_exposed', self::probe($git['report']->lastSnapshot(), ExposedFileReport::PROBE_GIT_REPOSITORY)['status'], $label);
        }
    }

    public function testUploadsListingsRecognizeApacheNginxLiteSpeedIisAndRequireTitleOrHeading(): void
    {
        $listings = [
            'apache' => '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><table><tr><td><a href="file.jpg">file.jpg</a></td></tr></table><address>Apache/2.4 Server at example.test Port 443</address></body></html>',
            'nginx' => '<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><hr><pre><a href="../">../</a><a href="file.jpg">file.jpg</a></pre><hr></body></html>',
            'litespeed' => '<!DOCTYPE html><html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><table><tr><td><a href="file.jpg">file.jpg</a></td></tr></table><address>LiteSpeed Web Server at example.test Port 443</address></body></html>',
            'iis' => '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd"><html xmlns="http://www.w3.org/1999/xhtml"><head><title>localhost - /uploads/</title></head><body><h1>localhost - /uploads/</h1><pre><A HREF="/">[To Parent Directory]</A><br><br><A HREF="/uploads/file.jpg">file.jpg</A></pre></body></html>',
        ];
        foreach ($listings as $label => $listing) {
            $uploads = $this->make(['http' => self::only('https://example.test/wp-content/uploads/', self::resp(200, $listing, ['Content-Type' => 'text/html']))]);
            $uploads['report']->run();
            self::assertSame('exposed', self::probe($uploads['report']->lastSnapshot(), ExposedFileReport::PROBE_UPLOADS_LISTING)['status'], $label);
        }

        foreach ([
            'prose mentions heading? no' => '<!DOCTYPE html><html><head><title>Uploads</title></head><body><h1>Our uploads</h1><p>Index of /uploads appears in this paragraph only.</p></body></html>',
            'heading different' => '<!DOCTYPE html><html><head><title>Index of everything</title></head><body><h1>Uploads</h1><p>Index of / uploads</p></body></html>',
            'iis title but no parent marker' => '<html><head><title>localhost - /uploads/</title></head><body><h1>localhost - /uploads/</h1></body></html>',
            'theme 404' => '<!DOCTYPE html><html><head><title>Page not found</title></head><body class="error404"><h1>Nothing found</h1><p>Index of /uploads, PHP Warning, DB_NAME and APP_KEY= are all mentioned here.</p></body></html>',
        ] as $label => $listing) {
            $uploads = $this->make(['http' => self::only('https://example.test/wp-content/uploads/', self::resp(200, $listing, ['Content-Type' => 'text/html']))]);
            $uploads['report']->run();
            self::assertSame('not_exposed', self::probe($uploads['report']->lastSnapshot(), ExposedFileReport::PROBE_UPLOADS_LISTING)['status'], $label);
        }
    }

    public function testAuthorEnumerationHandlesRedirectsArchivesCustomBaseAndIdsUpToThree(): void
    {
        $archive = '<!DOCTYPE html><html><head><title>Author Archives: Jane</title></head><body class="archive author author-jane author-2"><h1>Jane</h1><p>POSTS_BY_JANE_CANARY</p></body></html>';
        $soft = '<!DOCTYPE html><html><head><title>Page not found</title></head><body class="error404"><h1>Nothing found</h1></body></html>';

        $redirect = $this->make(['http' => self::responsesOr404([
            'https://example.test/?author=1' => self::resp(301, '', ['Location' => 'https://example.test/author/jane/']),
        ])]);
        $redirect['report']->run();
        self::assertSame('exposed', self::probe($redirect['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);

        $custom = $this->make(['http' => self::responsesOr404([
            'https://example.test/?author=1' => self::resp(302, '', ['Location' => 'https://example.test/writers/jane/']),
        ])]);
        $custom['control']->authorBase = 'writers';
        $custom['report']->run();
        self::assertSame('exposed', self::probe($custom['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);

        $wrongBase = $this->make(['http' => self::responsesOr404([
            'https://example.test/?author=1' => self::resp(302, '', ['Location' => 'https://example.test/writers/jane/']),
        ])]);
        $wrongBase['report']->run();
        self::assertSame('unverified', self::probe($wrongBase['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);

        $plain = $this->make(['http' => self::responsesOr404([
            'https://example.test/?author=1' => self::resp(404, $soft, ['Content-Type' => 'text/html']),
            'https://example.test/?author=2' => self::resp(200, $archive, ['Content-Type' => 'text/html']),
        ])]);
        $plain['report']->run();
        $probe = self::probe($plain['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION);
        self::assertSame('exposed', $probe['status']);
        self::assertSame(200, $probe['http_code']);
        self::assertStringNotContainsString('POSTS_BY_JANE_CANARY', serialize($plain['report']->lastSnapshot()));

        $third = $this->make(['http' => self::responsesOr404([
            'https://example.test/?author=1' => self::resp(404, $soft, ['Content-Type' => 'text/html']),
            'https://example.test/?author=2' => self::resp(404, $soft, ['Content-Type' => 'text/html']),
            'https://example.test/?author=3' => self::resp(301, '', ['Location' => 'https://example.test/author/third/']),
        ])]);
        $third['report']->run();
        self::assertSame('exposed', self::probe($third['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);

        $missing = $this->make(['http' => self::responsesOr404([])]);
        $missing['report']->run();
        self::assertSame('not_exposed', self::probe($missing['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);
        self::assertCount(3, array_filter($this->calls, static fn (array $call): bool => str_contains($call['url'], '?author=')));

        $unverifiedThenFound = $this->make(['http' => self::responsesOr404([
            'https://example.test/?author=1' => self::resp(429, 'slow down'),
            'https://example.test/?author=2' => self::resp(200, $archive, ['Content-Type' => 'text/html']),
        ])]);
        $unverifiedThenFound['report']->run();
        self::assertSame('exposed', self::probe($unverifiedThenFound['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status'], 'An unverified id does not hide a later exposed id.');

        $onlyUnverified = $this->make(['http' => self::responsesOr404([
            'https://example.test/?author=1' => self::resp(429, 'slow down'),
        ])]);
        $onlyUnverified['report']->run();
        self::assertSame('unverified', self::probe($onlyUnverified['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);
    }

    public function testAuthorArchivesWithLongHeadsUseBodyOrAuthorFeedCanonicalLinksWithin64Kb(): void
    {
        $body = '<body class="archive author author-jane author-2"><h1>Jane</h1></body></html>';
        foreach ([5000, 40000, 90000] as $headLength) {
            $head = str_repeat('<meta name="x" content="padding">', (int) ceil($headLength / 36));
            $html = '<!DOCTYPE html><html><head><title>Author</title>' . $head . '</head>' . $body;
            $h = $this->make(['http' => self::responsesOr404([
                'https://example.test/?author=1' => self::resp(200, $html, ['Content-Type' => 'text/html']),
            ])]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION);
            if ($headLength <= 40000) {
                self::assertSame('exposed', $probe['status'], 'Head length ' . $headLength);
            } else {
                self::assertSame('unverified', $probe['status'], 'A cut page without feed or canonical is unverified.');
                self::assertSame('incomplete', $probe['reason']);
            }
        }

        foreach ([
            'feed link' => '<link rel="alternate" type="application/rss+xml" title="Posts Feed" href="https://example.test/author/jane/feed/">',
            'canonical link' => '<link rel="canonical" href="https://example.test/author/jane/">',
            'plain canonical author query' => '<link rel="canonical" href="https://example.test/?author=1">',
        ] as $label => $link) {
            $html = '<!DOCTYPE html><html><head><title>Author</title>' . $link . str_repeat('<meta name="x" content="padding">', 2500) . '</head><body></body></html>';
            $h = $this->make(['http' => self::responsesOr404([
                'https://example.test/?author=1' => self::resp(200, $html, ['Content-Type' => 'text/html']),
            ])]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION);
            self::assertSame('exposed', $probe['status'], $label);
        }
    }

    public function testRestUsersListsOneTenAndOneHundredExactUsersAndRequestsFieldsSlugAndPerPage100(): void
    {
        foreach ([1, 10, 100] as $count) {
            $users = [];
            for ($i = 1; $i <= $count; ++$i) {
                $users[] = ['slug' => 'user-' . $i];
            }
            $body = (string) json_encode($users, JSON_UNESCAPED_UNICODE);
            $h = $this->make(['http' => static fn (string $url, array $args): mixed => str_contains($url, '/wp/v2/users') ? self::resp(200, $body, ['Content-Type' => 'application/json']) : self::resp(404, '')]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
            self::assertSame('exposed', $probe['status'], (string) $count);
            self::assertSame($count, $probe['user_count'], (string) $count);
            self::assertSame($count === 100, $probe['user_count_partial'], (string) $count);
            if ($count === 100) {
                self::assertTrue($probe['user_count_partial'], 'A full page of 100 reads at least 100.');
            }
            $usersCall = array_values(array_filter($this->calls, static fn (array $call): bool => str_contains($call['url'], '/wp/v2/users')));
            self::assertStringEndsWith('/wp-json/wp/v2/users?_fields=slug&per_page=100', $usersCall[0]['url']);
        }
    }

    public function testRestUsersCutOrUnreadableListReportsAtLeastOrUnverifiedNeverNotExposed(): void
    {
        $url = 'https://example.test/wp-json/wp/v2/users?_fields=slug&per_page=100';

        // A long multibyte bio before the first slug pushes the first complete user past 4 KB.
        $first = [
            'id' => 1,
            'name' => 'CANARY_USER',
            'url' => '',
            'description' => str_repeat('é', 5000),
            'link' => 'https://example.test/author/admin/',
            'slug' => 'admin',
        ];
        $long = (string) json_encode([$first]);
        self::assertGreaterThan(4096, strlen($long));
        $h = $this->make(['http' => self::only($url, self::resp(200, $long, ['Content-Type' => 'application/json']))]);
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
        self::assertSame('unverified', $probe['status'], 'A list that starts but shows no complete user is unverified.');
        self::assertSame('incomplete', $probe['reason']);
        self::assertStringNotContainsString('CANARY_USER', serialize($h['report']->lastSnapshot()));

        // A cut list with some complete users reports a lower bound.
        $many = [];
        for ($i = 1; $i <= 300; ++$i) {
            $many[] = ['slug' => 'user-' . str_pad((string) $i, 4, '0', STR_PAD_LEFT)];
        }
        $cut = (string) json_encode($many);
        self::assertGreaterThan(4096, strlen($cut));
        $h = $this->make(['http' => self::only($url, self::resp(200, $cut, ['Content-Type' => 'application/json']))]);
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
        self::assertSame('exposed', $probe['status']);
        self::assertTrue($probe['user_count_partial'], 'A cut list is reported as at least N.');
        self::assertGreaterThanOrEqual(100, $probe['user_count']);
        self::assertLessThan(300, $probe['user_count']);

        // Ten full user objects with long bios are also cut by the 4 KB cap.
        $ten = [];
        for ($i = 1; $i <= 10; ++$i) {
            $ten[] = [
                'id' => $i,
                'name' => 'Name ' . $i,
                'url' => '',
                'description' => str_repeat('palabra ', 100),
                'link' => 'https://example.test/author/user-' . $i . '/',
                'slug' => 'user-' . $i,
                'meta' => [],
                '_links' => ['self' => [['href' => 'https://example.test/wp-json/wp/v2/users/' . $i]]],
            ];
        }
        $tenBody = (string) json_encode($ten);
        self::assertGreaterThan(4096, strlen($tenBody));
        $h = $this->make(['http' => self::only($url, self::resp(200, $tenBody, ['Content-Type' => 'application/json']))]);
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
        self::assertContains($probe['status'], ['exposed', 'unverified']);
        if ($probe['status'] === 'exposed') {
            self::assertTrue($probe['user_count_partial']);
            self::assertLessThanOrEqual(10, $probe['user_count']);
            self::assertGreaterThanOrEqual(1, $probe['user_count']);
        } else {
            self::assertSame('incomplete', $probe['reason']);
        }

        foreach ([
            'bom before json' => ["\xEF\xBB\xBF[{\"slug\":\"admin\"}]", 'exposed', 1],
            'bom before printed notice' => ["\xEF\xBB\xBF<br />\n<b>Notice</b>: Undefined variable in <b>/var/www/x.php</b> on line <b>1</b><br />\n[{\"slug\":\"admin\"},{\"slug\":\"editor\"}]", 'exposed', 2],
            'plain php notice before json' => ["PHP Notice: Undefined index in /var/www/x.php on line 1\n[{\"slug\":\"admin\"}]", 'exposed', 1],
        ] as $label => [$body, $expected, $count]) {
            $h = $this->make(['http' => self::only($url, self::resp(200, (string) $body, ['Content-Type' => 'application/json']))]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
            self::assertSame($expected, $probe['status'], $label);
            self::assertSame($count, $probe['user_count'], $label);
        }

        foreach ([
            'empty array' => '[ ]',
            'no slug objects' => '[{"id":1,"name":"x"}]',
            'object error' => '{"code":"rest_user_cannot_view"}',
        ] as $label => $body) {
            $h = $this->make(['http' => self::only($url, self::resp(200, (string) $body, ['Content-Type' => 'application/json']))]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
            self::assertSame('not_exposed', $probe['status'], $label);
            self::assertSame(0, $probe['user_count'], $label);
            self::assertFalse($probe['user_count_partial'], $label);
        }

        foreach ([
            'html' => '<!DOCTYPE html><html>{"slug":"admin"}</html>',
            'blog listing users in prose' => '<!DOCTYPE html><html><body><p>[{"slug":"admin"}]</p></body></html>',
            'empty body' => '',
            'half json' => '{not json',
        ] as $label => $body) {
            $h = $this->make(['http' => self::only($url, self::resp(200, (string) $body, ['Content-Type' => 'application/json']))]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
            self::assertSame('unverified', $probe['status'], $label);
            self::assertSame('not_json', $probe['reason'], $label);
            self::assertSame(0, $probe['user_count'], $label);
            self::assertFalse($probe['user_count_partial'], $label);
        }

        $h = $this->make();
        $h['report']->run();
        self::assertSame('not_exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING)['status'], '404 remains definite not exposed.');
    }

    public function testEverySignatureRejectsForbiddenNotFoundSoft404EmptyBinaryAndDownloadAnswers(): void
    {
        $binary = "\x00\x01\xFF\xFE\x00binary";
        $soft = '<!DOCTYPE html><html><body><h1>Page not found</h1><p>PHP Warning: DB_NAME APP_KEY=1 ref: refs/heads/main Index of /uploads</p></body></html>';
        foreach ([
            '403' => static fn (string $url, array $args): array => self::resp(403, "PHP Fatal error: DB_NAME APP_KEY=1 ref: refs/heads/main Index of /", ['Content-Type' => 'text/html']),
            '404' => static fn (string $url, array $args): array => self::resp(404, "PHP Fatal error: DB_NAME APP_KEY=1 ref: refs/heads/main Index of /", ['Content-Type' => 'text/html']),
            'soft 404' => static fn (string $url, array $args): array => str_contains($url, '/wp/v2/users') ? self::resp(200, '[]', ['Content-Type' => 'application/json']) : self::resp(200, $soft, ['Content-Type' => 'text/html']),
            'empty 200' => static fn (string $url, array $args): array => self::resp(200, ''),
            'binary' => static fn (string $url, array $args): array => self::resp(200, $binary, ['Content-Type' => 'application/octet-stream']),
            'download' => static fn (string $url, array $args): array => self::resp(200, '', ['Content-Disposition' => 'attachment; filename="site.sql"', 'Content-Type' => 'application/octet-stream']),
        ] as $label => $http) {
            $h = $this->make(['http' => $http]);
            $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            foreach ($snapshot['probes'] as $probe) {
                if ($probe['key'] === ExposedFileReport::PROBE_REST_USER_LISTING && in_array($label, ['empty 200', 'binary', 'download'], true)) {
                    self::assertSame('unverified', $probe['status'], $label . ': ' . $probe['key']);
                    self::assertSame('not_json', $probe['reason'], $label . ': ' . $probe['key']);
                } else {
                    self::assertSame('not_exposed', $probe['status'], $label . ': ' . $probe['key']);
                }
            }
        }
    }

    public function testStatusTableDefiniteAnswersStayNotExposedAndIndefiniteAnswersAreNeverNotExposed(): void
    {
        $definite = [200, 206, 401, 403, 404, 406, 410];
        $indefinite = [400, 408, 409, 422, 429, 500, 502, 503, 504];
        $bodies = [
            ExposedFileReport::PROBE_REST_USER_LISTING => '[]',
            ExposedFileReport::PROBE_AUTHOR_ENUMERATION => '<!DOCTYPE html><html><head></head><body class="error404">nope</body></html>',
        ];

        foreach (ExposedFileReport::PROBE_KEYS as $key) {
            $body = $bodies[$key] ?? "plain response\n";
            foreach ($definite as $code) {
                $h = $this->make(['http' => static fn (string $url, array $args): mixed => self::isControlUrl($url) ? self::resp(404, '') : self::resp($code, $body, ['Content-Type' => 'text/plain'])]);
                $h['report']->run();
                self::assertSame('not_exposed', self::probe($h['report']->lastSnapshot(), $key)['status'], $key . ' ' . $code);
            }
            foreach ($indefinite as $code) {
                $h = $this->make(['http' => static fn (string $url, array $args): mixed => self::isControlUrl($url) ? self::resp(404, '') : self::resp($code, $body, ['Content-Type' => 'text/plain'])]);
                $h['report']->run();
                $probe = self::probe($h['report']->lastSnapshot(), $key);
                self::assertSame('unverified', $probe['status'], $key . ' ' . $code . ' must never end not_exposed');
                self::assertSame('http_status', $probe['reason'], $key . ' ' . $code);
            }
            $emptyPartial = $this->make(['http' => static fn (string $url, array $args): mixed => self::isControlUrl($url) ? self::resp(404, '') : self::resp(206, '', ['Content-Range' => 'bytes 0-0/100'])]);
            $emptyPartial['report']->run();
            $probe = self::probe($emptyPartial['report']->lastSnapshot(), $key);
            self::assertSame('unverified', $probe['status'], $key . ' 206 empty body must be unverified');
            self::assertSame('empty_partial', $probe['reason'], $key . ' 206 empty body');
        }
    }

    public function testRealTheme404AndDeveloperBlogPostMentioningSignaturesAreNotExposed(): void
    {
        $theme404 = <<<'HTML'
<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="UTF-8">
<title>Page not found &#8211; Example Site</title>
</head>
<body class="error404 no-customize-support wp-embed-responsive">
<div id="page"><main id="main"><h1>Oops! That page can&rsquo;t be found.</h1>
<p>Debugging notes mention PHP Warning: something, PHP Fatal error: something, DB_NAME and DB_PASSWORD, APP_KEY=secret, export DB_HOST = localhost, Index of /uploads, ref: refs/heads/main, and a 40-character hash aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.</p>
<pre>APP_KEY=CANARY_BLOG_ENV
DB_PASSWORD='CANARY_BLOG_DB'
PHP Warning: CANARY_BLOG_LOG</pre>
</main></div>
</body>
</html>
HTML;
        $blogPost = <<<'HTML'
<!DOCTYPE html>
<html><head><title>How to configure WordPress</title></head>
<body class="single single-post"><article><h1>Configuration notes</h1>
<p>Never expose your <code>APP_KEY=secret</code> or <code>DB_PASSWORD='x'</code>; an Apache server might print <em>Index of /uploads</em>.</p>
<pre><code># .env example
export APP_KEY=example
DB_NAME=example
</code></pre>
<pre>PHP Warning: example stack trace
#0 /example/file.php(1): demo()
</pre>
</article></body></html>
HTML;

        foreach (['theme404' => $theme404, 'blogPost' => $blogPost] as $label => $html) {
            $h = $this->make(['http' => static fn (string $url, array $args): mixed => str_contains($url, '/wp/v2/users') ? self::resp(200, '[]', ['Content-Type' => 'application/json']) : self::resp(200, $html, ['Content-Type' => 'text/html'])]);
            $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            foreach ($snapshot['probes'] as $probe) {
                self::assertSame('not_exposed', $probe['status'], $label . ': ' . $probe['key']);
            }
            self::assertStringNotContainsString('CANARY_BLOG', serialize($snapshot));
        }
    }

    public function testFollowsExactlyOneSchemeOrWwwRedirectWithSamePathQueryAndDefaultPorts(): void
    {
        foreach ([
            'https scheme' => ['http://example.test', 'https://example.test/.env'],
            'www host' => ['https://example.test', 'https://www.example.test/.env'],
            'default ports normalized' => ['http://example.test:80', 'https://example.test:443/.env'],
            'www and explicit default port' => ['https://example.test', 'https://www.example.test:443/.env'],
        ] as $label => [$home, $location]) {
            $initial = rtrim($home, '/') . '/.env';
            $h = $this->make(['http' => static function (string $url, array $args) use ($initial, $location): mixed {
                if (self::isControlUrl($url)) {
                    return self::resp(404, '');
                }
                if ($url === $initial) {
                    return self::resp(301, '', ['Location' => $location]);
                }

                return self::resp(200, "APP_KEY=secret\n", ['Content-Type' => 'text/plain']);
            }]);
            $h['control']->home = $home;
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
            self::assertSame('exposed', $probe['status'], $label);
            self::assertCount(2, array_filter($this->calls, static fn (array $call): bool => str_contains($call['url'], '.env')), $label);
        }

        // Same explicit non-default local port and scheme change is allowed.
        $local = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if ($url === 'http://127.0.0.1:8080/.env') {
                return self::resp(302, '', ['Location' => 'https://127.0.0.1:8080/.env']);
            }

            return self::resp(200, "APP_KEY=secret\n", ['Content-Type' => 'text/plain']);
        }]);
        $local['control']->home = 'http://127.0.0.1:8080';
        $local['report']->run();
        self::assertSame('exposed', self::probe($local['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE)['status']);

        foreach ([
            'login page' => 'https://example.test/wp-login.php',
            'home page' => 'https://example.test/',
            'canonical path' => 'https://example.test/canonical/.env',
            'query change' => 'https://example.test/.env?x=1',
            'port change' => 'https://example.test:8443/.env',
            'external host' => 'https://elsewhere.test/.env',
            'subdomain' => 'https://admin.example.test/.env',
        ] as $label => $location) {
            $h = $this->make(['http' => self::responsesOr404([
                'https://example.test/.env' => self::resp(302, '', ['Location' => $location]),
            ])]);
            $h['report']->run();
            $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
            self::assertSame('unverified', $probe['status'], $label);
            self::assertSame('redirect', $probe['reason'], $label);
            self::assertCount(1, array_filter($this->calls, static fn (array $call): bool => str_contains($call['url'], '.env')), $label);
        }

        $missing = $this->make(['http' => self::responsesOr404([
            'https://example.test/.env' => self::resp(302, ''),
        ])]);
        $missing['report']->run();
        self::assertSame('unverified', self::probe($missing['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE)['status']);

        $second = $this->make(['http' => static function (string $url, array $args): mixed {
            if (str_contains($url, '/' . chr(46) . 'env')) {
                return self::resp(301, '', ['Location' => 'https://www.example.test/.env']);
            }

            return self::resp(404, '');
        }]);
        $second['report']->run();
        $probe = self::probe($second['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
        self::assertSame('unverified', $probe['status']);
        self::assertSame('redirect', $probe['reason']);

        $author = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if ($url === 'https://example.test/?author=1') {
                return self::resp(301, '', ['Location' => 'https://www.example.test/?author=1']);
            }

            return self::resp(302, '', ['Location' => 'https://www.example.test/author/admin/']);
        }]);
        $author['report']->run();
        self::assertSame('exposed', self::probe($author['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);

        $authorLogin = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_contains($url, '?author=')) {
                return self::resp(302, '', ['Location' => 'https://example.test/wp-login.php']);
            }

            return self::resp(200, '<!DOCTYPE html><html><body>Login</body></html>', ['Content-Type' => 'text/html']);
        }]);
        $authorLogin['report']->run();
        self::assertSame('unverified', self::probe($authorLogin['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);
    }

    public function testPartialContentIsExposedAndAnIgnoredRangeStillWorksWithinTheLimit(): void
    {
        $h = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(206, "PHP Warning: partial\n", ['Content-Type' => 'text/plain', 'Content-Range' => 'bytes 0-4095/99999']))]);
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertSame('exposed', $probe['status']);
        self::assertSame(206, $probe['http_code']);

        $huge = "PHP Warning: first line\r\n" . str_repeat("padding line\r\n", 10000);
        $h = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, $huge, ['Content-Type' => 'text/plain']))]);
        $h['report']->run();
        self::assertSame('exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        self::assertLessThan(10000, strlen(serialize($h['report']->lastSnapshot())));
    }

    public function testControlRedirectNormalizationFollowsCanonicalRedirectsAndFailsSafe(): void
    {
        $loginResponse = static function (string $url, array $args): mixed {
            $parts = parse_url($url);
            $path = (string) ($parts['path'] ?? '/');
            $query = (string) ($parts['query'] ?? '');
            if ($path === '/wp-login.php') {
                return self::resp(200, '<!DOCTYPE html><html><head><title>Log In</title></head><body class="login"><h1>Log In</h1></body></html>', ['Content-Type' => 'text/html']);
            }
            $requested = 'https://example.test' . $path . ($query !== '' ? '?' . $query : '');

            return self::resp(302, '', ['Location' => '/wp-login.php?redirect_to=' . rawurlencode($requested)]);
        };
        $h = $this->make(['http' => $loginResponse]);
        $h['report']->run();
        $snapshot = $h['report']->lastSnapshot();
        self::assertSame(ExposedFileReport::RUN_CHECKED, $h['report']->run());
        foreach ($snapshot['probes'] as $probe) {
            self::assertSame('not_exposed', $probe['status'], 'Force-login answers match the missing-file control: ' . $probe['key']);
        }
        self::assertSame('good', (new SiteHealthDiagnostics(exposedFileReport: $h['report']))->exposedFiles()['status']);

        // Trailing slash canonical redirect is followed and never taken for missing.
        $trailing = $this->make(['http' => static function (string $url, array $args): mixed {
            if ($url === 'https://example.test/.env') {
                return self::resp(301, '', ['Location' => 'https://example.test/.env/']);
            }
            if ($url === 'https://example.test/.env/') {
                return self::resp(200, "APP_KEY=secret\n", ['Content-Type' => 'text/plain']);
            }

            return self::resp(404, '');
        }]);
        $trailing['report']->run();
        self::assertSame('exposed', self::probe($trailing['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE)['status']);

        // A failed control leaves redirects unverified.
        $failedControl = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(503, 'Service Unavailable');
            }
            if (str_contains($url, '/' . chr(46) . 'env')) {
                return self::resp(302, '', ['Location' => '/wp-login.php']);
            }

            return self::resp(404, '');
        }]);
        $failedControl['report']->run();
        $probe = self::probe($failedControl['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
        self::assertSame('unverified', $probe['status']);
        self::assertSame('redirect', $probe['reason']);
    }

    public function testControlPageChallengeVersusSoft404AndRealExposureWins(): void
    {
        $challengeHtml = '<!DOCTYPE html><html><head><title>Checking your browser</title></head><body><h1>Just a moment</h1></body></html>';
        $challenge = $this->make(['http' => static fn (string $url, array $args): mixed => self::resp(200, $challengeHtml, ['Content-Type' => 'text/html'])]);
        $challengeStatus = $challenge['report']->run();
        $snapshot = $challenge['report']->lastSnapshot();
        self::assertSame(ExposedFileReport::RUN_UNAVAILABLE, $challengeStatus);
        foreach ($snapshot['probes'] as $probe) {
            self::assertSame('unverified', $probe['status'], 'Challenge page unanswered probe: ' . $probe['key']);
            self::assertSame('front_page', $probe['reason'], 'Challenge page reason: ' . $probe['key']);
        }
        self::assertSame('recommended', (new SiteHealthDiagnostics(exposedFileReport: $challenge['report']))->exposedFiles()['status']);

        $soft404 = '<!DOCTYPE html><html><head><title>Page not found</title></head><body class="error404"><h1>Oops</h1></body></html>';
        $soft = $this->make(['http' => static function (string $url, array $args) use ($soft404): mixed {
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[]', ['Content-Type' => 'application/json']);
            }

            return self::resp(200, $soft404, ['Content-Type' => 'text/html']);
        }]);
        $soft['report']->run();
        foreach ($soft['report']->lastSnapshot()['probes'] as $probe) {
            self::assertSame('not_exposed', $probe['status'], 'Ordinary soft-404 stays not exposed: ' . $probe['key']);
        }
        self::assertSame('good', (new SiteHealthDiagnostics(exposedFileReport: $soft['report']))->exposedFiles()['status']);

        $wins = $this->make(['http' => static function (string $url, array $args) use ($challengeHtml): mixed {
            if (str_ends_with($url, '/debug.log')) {
                return self::resp(200, "PHP Warning: real exposure <html >\n", ['Content-Type' => 'text/html']);
            }

            return self::resp(200, $challengeHtml, ['Content-Type' => 'text/html']);
        }]);
        $wins['report']->run();
        $snapshot = $wins['report']->lastSnapshot();
        self::assertSame('exposed', self::probe($snapshot, ExposedFileReport::PROBE_DEBUG_LOG)['status'], 'A real exposure wins over control reasoning.');
        self::assertSame('unverified', self::probe($snapshot, ExposedFileReport::PROBE_ENV_FILE)['status']);
        self::assertSame('critical', (new SiteHealthDiagnostics(exposedFileReport: $wins['report']))->exposedFiles()['status']);
    }

    public function testCompleteSiteScenariosReachExpectedRunStatusSiteHealthAndEveryProbe(): void
    {
        $soft404 = '<!DOCTYPE html><html><head><title>Page not found</title></head><body class="error404"><h1>Oops</h1></body></html>';
        $challenge = '<!DOCTYPE html><html><head><title>Checking your browser</title></head><body><h1>Just a moment</h1></body></html>';
        $home = '<!DOCTYPE html><html><head><title>Home</title></head><body><h1>Home</h1></body></html>';
        $scenarios = [
            'default_wordpress' => [
                'http' => static function (string $url, array $args) use ($soft404): mixed {
                    if (str_contains($url, '/wp/v2/users')) {
                        return self::resp(200, '[]', ['Content-Type' => 'application/json']);
                    }

                    return self::resp(404, $soft404, ['Content-Type' => 'text/html']);
                },
                'run' => ExposedFileReport::RUN_CHECKED,
                'health' => 'good',
                'status' => 'not_exposed',
            ],
            'rest_blocked_author_404' => [
                'http' => static function (string $url, array $args) use ($soft404): mixed {
                    if (str_contains($url, '/wp/v2/users')) {
                        return self::resp(403, '{"code":"rest_forbidden"}', ['Content-Type' => 'application/json']);
                    }

                    return self::resp(404, $soft404, ['Content-Type' => 'text/html']);
                },
                'run' => ExposedFileReport::RUN_CHECKED,
                'health' => 'good',
                'status' => 'not_exposed',
            ],
            'author_redirect_home' => [
                'http' => static function (string $url, array $args) use ($soft404): mixed {
                    if (str_contains($url, '?author=')) {
                        return self::resp(302, '', ['Location' => '/']);
                    }
                    if (str_contains($url, '/wp/v2/users')) {
                        return self::resp(200, '[]', ['Content-Type' => 'application/json']);
                    }

                    return self::resp(404, $soft404, ['Content-Type' => 'text/html']);
                },
                'run' => ExposedFileReport::RUN_CHECKED,
                'health' => 'good',
                'status' => 'not_exposed',
            ],
            '404_redirect_home' => [
                'http' => static function (string $url, array $args) use ($home): mixed {
                    $path = (string) parse_url($url, PHP_URL_PATH);
                    $query = (string) parse_url($url, PHP_URL_QUERY);
                    if ($path === '/' && $query === '') {
                        return self::resp(200, $home, ['Content-Type' => 'text/html']);
                    }

                    return self::resp(302, '', ['Location' => '/']);
                },
                'run' => ExposedFileReport::RUN_CHECKED,
                'health' => 'good',
                'status' => 'not_exposed',
            ],
            'force_login' => [
                'http' => static function (string $url, array $args) use ($home): mixed {
                    $parts = parse_url($url);
                    $path = (string) ($parts['path'] ?? '/');
                    $query = (string) ($parts['query'] ?? '');
                    if ($path === '/wp-login.php') {
                        return self::resp(200, $home, ['Content-Type' => 'text/html']);
                    }
                    $requested = 'https://example.test' . $path . ($query !== '' ? '?' . $query : '');

                    return self::resp(302, '', ['Location' => '/wp-login.php?redirect_to=' . rawurlencode($requested)]);
                },
                'run' => ExposedFileReport::RUN_CHECKED,
                'health' => 'good',
                'status' => 'not_exposed',
            ],
            'challenge_200_everywhere' => [
                'http' => static fn (string $url, array $args): mixed => self::resp(200, $challenge, ['Content-Type' => 'text/html']),
                'run' => ExposedFileReport::RUN_UNAVAILABLE,
                'health' => 'recommended',
                'status' => 'unverified',
            ],
            'soft404_200' => [
                'http' => static function (string $url, array $args) use ($soft404): mixed {
                    if (str_contains($url, '/wp/v2/users')) {
                        return self::resp(200, '[]', ['Content-Type' => 'application/json']);
                    }

                    return self::resp(200, $soft404, ['Content-Type' => 'text/html']);
                },
                'run' => ExposedFileReport::RUN_CHECKED,
                'health' => 'good',
                'status' => 'not_exposed',
            ],
            'maintenance_503' => [
                'http' => static fn (string $url, array $args): mixed => self::resp(503, 'Service Unavailable'),
                'run' => ExposedFileReport::RUN_UNAVAILABLE,
                'health' => 'recommended',
                'status' => 'unverified',
            ],
        ];

        foreach ($scenarios as $name => $scenario) {
            $h = $this->make(['http' => $scenario['http']]);
            $status = $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            self::assertSame($scenario['run'], $status, $name . ' run');
            self::assertSame($scenario['health'], (new SiteHealthDiagnostics(exposedFileReport: $h['report']))->exposedFiles()['status'], $name . ' health');
            foreach ($snapshot['probes'] as $probe) {
                self::assertSame($scenario['status'], $probe['status'], $name . ': ' . $probe['key']);
            }
            if ($scenario['health'] === 'good') {
                self::assertSame(ExposedFileReport::RUN_CHECKED, $status, $name . ' healthy site reaches checked');
            }
        }

        // Slow site over two runs: first run cuts by budget, second checks pending first and all again.
        $h = $this->make();
        $h['control']->now = self::NOW;
        $control = $h['control'];
        $control->phase = 1;
        $control->http = function (string $url, array $args) use ($control, $soft404): mixed {
            if ($control->phase === 1 && str_ends_with($url, '/debug.log')) {
                return self::resp(200, "PHP Warning: slow exposure\n");
            }
            if ($control->phase === 1 && str_contains($url, '/' . chr(46) . 'env')) {
                $control->now = self::NOW + 25;

                return self::resp(404, $soft404, ['Content-Type' => 'text/html']);
            }
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[]', ['Content-Type' => 'application/json']);
            }

            return self::resp(404, $soft404, ['Content-Type' => 'text/html']);
        };
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $h['report']->run());
        $first = $h['report']->lastSnapshot();
        self::assertSame('exposed', self::probe($first, ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        self::assertSame('budget', self::probe($first, ExposedFileReport::PROBE_GIT_REPOSITORY)['reason']);
        $this->calls = [];
        $control->phase = 2;
        $control->now = self::NOW + 100;
        self::assertSame(ExposedFileReport::RUN_CHECKED, $h['report']->run());
        $urls = array_column($this->calls, 'url');
        self::assertTrue(self::isControlUrl($urls[0]));
        self::assertStringContainsString('wp-config.php', $urls[1], 'Pending probes go first after the control.');
        self::assertContains('https://example.test/wp-content/debug.log', $urls);
        self::assertSame('not_exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        self::assertSame('good', (new SiteHealthDiagnostics(exposedFileReport: $h['report']))->exposedFiles()['status']);
    }

    public function testRedirectKeepingTheRequestedPathToAnotherHostNeverMatchesControlForEveryFileProbe(): void
    {
        $h = $this->make(['http' => static function (string $url, array $args): mixed {
            $path = (string) parse_url($url, PHP_URL_PATH);
            $query = (string) parse_url($url, PHP_URL_QUERY);
            $target = 'https://other.test' . $path . ($query !== '' ? '?' . $query : '');

            return self::resp(302, '', ['Location' => $target]);
        }]);
        $h['report']->run();
        $snapshot = $h['report']->lastSnapshot();
        foreach ([ExposedFileReport::PROBE_DEBUG_LOG, ExposedFileReport::PROBE_ENV_FILE, ExposedFileReport::PROBE_WP_CONFIG_BACKUP, ExposedFileReport::PROBE_GIT_REPOSITORY] as $key) {
            $probe = self::probe($snapshot, $key);
            self::assertSame('unverified', $probe['status'], $key . ' redirected to another host keeping its path');
            self::assertSame('redirect', $probe['reason'], $key);
        }

        $base = 'https://example.test/wp-config.php';
        $txtOnly = $this->make(['http' => static function (string $url, array $args) use ($base): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if ($url === $base . '.txt') {
                return self::resp(302, '', ['Location' => 'https://other.test/wp-config.php.txt']);
            }

            return self::resp(404, '');
        }]);
        $txtOnly['report']->run();
        $probe = self::probe($txtOnly['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('unverified', $probe['status'], 'The control has no extension, so a rule for .txt cannot decide the comparison.');
        self::assertSame(['.txt'], $probe['unchecked_suffixes']);
        self::assertSame('redirect', $probe['unchecked_reasons']['.txt']);
    }

    public function testTwoHopHttpHttpsWwwChainIsNotFollowedTwiceAndDoesNotThrow(): void
    {
        $h = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if ($url === 'http://example.test/.env') {
                return self::resp(301, '', ['Location' => 'https://example.test/.env']);
            }
            if ($url === 'https://example.test/.env') {
                return self::resp(301, '', ['Location' => 'https://www.example.test/.env']);
            }

            return self::resp(200, "APP_KEY=secret\n", ['Content-Type' => 'text/plain']);
        }]);
        $h['control']->home = 'http://example.test';
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
        self::assertSame('unverified', $probe['status']);
        self::assertSame('redirect', $probe['reason']);
    }

    public function testEmptyMissingAndMalformedLinkAndBodyAttributesNeverAbortAndRecordReadableSnapshot(): void
    {
        $malformed = [
            '<!DOCTYPE html><html><head><link rel="icon" href=""><link rel="" href><link href></head><body class="archive author author-1">ok</body></html>',
            '<!DOCTYPE html><html><head><link rel="canonical" href=""><link type="" href=""></head><body class="">nope</body></html>',
            '<!DOCTYPE html><html><head><link rel=canonical href=></head><body class=>oops</body></html>',
            '<!DOCTYPE html><html><head><link rel=alternate type=application/rss+xml href=></head><body>plain</body></html>',
            '<!DOCTYPE html><html><head></head><body class>missing value</body></html>',
        ];
        foreach ($malformed as $index => $html) {
            $h = $this->make(['http' => static function (string $url, array $args) use ($html): mixed {
                if (self::isControlUrl($url)) {
                    return self::resp(404, '');
                }
                if (str_contains($url, '?author=')) {
                    return self::resp(200, $html, ['Content-Type' => 'text/html']);
                }

                return self::resp(404, '');
            }]);
            $status = $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            self::assertNotNull($snapshot, 'Malformed attributes case ' . $index);
            self::assertContains($status, [ExposedFileReport::RUN_CHECKED, ExposedFileReport::RUN_PARTIAL]);
            $probe = self::probe($snapshot, ExposedFileReport::PROBE_AUTHOR_ENUMERATION);
            self::assertContains($probe['status'], ['exposed', 'not_exposed', 'unverified'], 'case ' . $index);
        }
    }

    public function testFuzzOddBodiesHeadersAndCodesAlwaysRecordReadableSnapshotAndNeverThrow(): void
    {
        $responses = [
            ['response' => ['code' => 200], 'headers' => [], 'body' => ''],
            ['response' => ['code' => 200], 'headers' => null, 'body' => "\x00\xFF<html <!--"],
            ['response' => ['code' => 200], 'headers' => ['location' => ['a', 'b'], 'content-length' => 'garbage'], 'body' => '<link rel="icon" href=""><body class="">'],
            ['response' => ['code' => 206], 'headers' => [], 'body' => ''],
            ['response' => ['code' => 204], 'headers' => [], 'body' => ''],
            ['response' => ['code' => 301], 'headers' => ['Location' => '://////abc'], 'body' => "\x00"],
            ['response' => ['code' => 302], 'headers' => ['Location' => 'https://other.test/' . str_repeat('a', 3000)], 'body' => ''],
            ['response' => ['code' => 418], 'headers' => [], 'body' => 'teapot'],
            ['response' => ['code' => 200], 'headers' => [], 'body' => str_repeat("\xFF\x00", 3000)],
            ['response' => ['code' => 200], 'headers' => [], 'body' => '<!-- c --><br /><b>Notice</b>: x<br />\n<!DOCTYPE html><html><body>name="viewport"</body></html>'],
            ['response' => ['code' => 200], 'headers' => [], 'body' => '{"broken"'],
            ['response' => ['code' => 200], 'headers' => [], 'body' => '<link rel=alternate type=application/rss+xml href=>'],
            ['response' => ['code' => 599], 'headers' => [], 'body' => 'odd'],
            ['response' => ['code' => 600], 'headers' => [], 'body' => 'out of range'],
            ['response' => ['code' => '200'], 'headers' => [], 'body' => 'string code'],
        ];
        foreach ($responses as $index => $response) {
            $h = $this->make(['http' => static fn (string $url, array $args): mixed => $response]);
            $status = $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            self::assertNotNull($snapshot, 'Fuzz case ' . $index . ' records a readable snapshot');
            self::assertContains($status, [ExposedFileReport::RUN_CHECKED, ExposedFileReport::RUN_PARTIAL, ExposedFileReport::RUN_UNAVAILABLE], 'Fuzz case ' . $index);
            self::assertSame(ExposedFileReport::PROBE_KEYS, array_column($snapshot['probes'], 'key'));
            self::assertSame(ExposedFileReport::REQUEST_KEYS, array_column($snapshot['requests'], 'key'));
        }
    }

    public function testCommentsAndPhpNoticeBeforeDoctypeStayHtmlAndMarkdownJavascriptNeverFalseExpose(): void
    {
        foreach ([
            'one comment' => '<!-- comment -->\n<!DOCTYPE html><html><body>name="viewport"</body></html>',
            'several comments' => '<!-- a --><!-- b -->\n<!-- c --><!DOCTYPE html><html><body>name="viewport"</body></html>',
            'php notice' => '<br />\n<b>Notice</b>: Undefined variable in <b>/var/www/x.php</b> on line <b>1</b><br />\n<!DOCTYPE html><html><body>name="viewport"</body></html>',
            'comment and notice' => '<!-- c --><br />\n<b>Warning</b>: something<br />\n<!DOCTYPE html><html><body>name="viewport"</body></html>',
        ] as $label => $html) {
            $h = $this->make(['http' => static function (string $url, array $args) use ($html): mixed {
                if (str_contains($url, '/wp/v2/users')) {
                    return self::resp(200, '[]', ['Content-Type' => 'application/json']);
                }

                return self::resp(200, $html, ['Content-Type' => 'text/html']);
            }]);
            $h['report']->run();
            foreach ($h['report']->lastSnapshot()['probes'] as $probe) {
                self::assertSame('not_exposed', $probe['status'], $label . ': ' . $probe['key']);
            }
            self::assertSame('good', (new SiteHealthDiagnostics(exposedFileReport: $h['report']))->exposedFiles()['status'], $label);
        }

        foreach ([
            'markdown' => "# Page not found\n\nname = value\n",
            'javascript' => "var page = 'not found';\nconsole.log(page);\n",
        ] as $label => $body) {
            $h = $this->make(['http' => static fn (string $url, array $args): mixed => self::resp(200, $body, ['Content-Type' => 'text/html'])]);
            $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            self::assertNotNull($snapshot, $label);
            foreach ($snapshot['probes'] as $probe) {
                self::assertNotSame('exposed', $probe['status'], $label . ': ' . $probe['key']);
            }
        }
    }

    public function testRealEnvOnSoft404SiteStaysExposedAndControlSignatureMatchProvesNothing(): void
    {
        $soft = '<!DOCTYPE html><html><head><title>Page not found</title></head><body>name="viewport"</body></html>';
        $h = $this->make(['http' => static function (string $url, array $args) use ($soft): mixed {
            if (str_contains($url, '/' . chr(46) . 'env')) {
                return self::resp(200, "APP_KEY=real\n", ['Content-Type' => 'text/plain']);
            }
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[]', ['Content-Type' => 'application/json']);
            }

            return self::resp(200, $soft, ['Content-Type' => 'text/html']);
        }]);
        $h['report']->run();
        self::assertSame('exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE)['status']);
        self::assertSame('critical', (new SiteHealthDiagnostics(exposedFileReport: $h['report']))->exposedFiles()['status']);

        $collision = $this->make(['http' => static function (string $url, array $args): mixed {
            if (str_contains($url, '/' . chr(46) . 'env')) {
                return self::resp(200, "APP_KEY=probe\n", ['Content-Type' => 'text/plain']);
            }
            if (self::isControlUrl($url)) {
                return self::resp(200, "APP_KEY=control\n", ['Content-Type' => 'text/plain']);
            }

            return self::resp(404, '');
        }]);
        $collision['report']->run();
        $probe = self::probe($collision['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
        self::assertSame('unverified', $probe['status'], 'A signature matched by the control body proves nothing.');
        self::assertSame('control_signature', $probe['reason']);
    }

    public function testLanguageHomeRedirectAndJsonObjectUserList(): void
    {
        $h = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_contains($url, '?author=')) {
                return self::resp(302, '', ['Location' => '/es/']);
            }
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '{"1":{"slug":"admin"},"2":{"slug":"editor"}}', ['Content-Type' => 'application/json']);
            }

            return self::resp(404, '');
        }]);
        $h['report']->run();
        self::assertSame('not_exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
        self::assertSame('exposed', $probe['status']);
        self::assertSame(2, $probe['user_count']);

        $nonUsers = $this->make(['http' => static function (string $url, array $args): mixed {
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '{"code":"rest_user_cannot_view"}', ['Content-Type' => 'application/json']);
            }

            return self::resp(404, '');
        }]);
        $nonUsers['report']->run();
        self::assertSame('not_exposed', self::probe($nonUsers['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING)['status']);
    }

    public function testQueueRunsUnansweredRequestsFirstThenTheRestOldestAnsweredFirst(): void
    {
        $seed = $this->make();
        $seed['report']->run();
        $base = $seed['report']->lastSnapshot();
        self::assertNotNull($base);
        // Pending requests are ordered by their last attempt, even when an earlier answer differs.
        $pending = ['git_repository' => [10, 30], 'env_file' => [5, 50]];
        $rest = [];
        $byKey = [];
        foreach (ExposedFileReport::REQUEST_KEYS as $index => $key) {
            if (isset($pending[$key])) {
                $byKey[$key] = ['key' => $key, 'unanswered' => true, 'last_answered_at' => $pending[$key][0], 'last_exposed_at' => 0, 'last_attempt_at' => $pending[$key][1]];
                continue;
            }
            $state = ['key' => $key, 'unanswered' => false, 'last_answered_at' => 1000 - $index, 'last_exposed_at' => 0, 'last_attempt_at' => 1000 - $index];
            $rest[] = $state;
            $byKey[$key] = $state;
        }
        $stored = $base;
        $stored['requests'] = [];
        foreach (ExposedFileReport::REQUEST_KEYS as $key) {
            $stored['requests'][] = $byKey[$key];
        }

        $h = $this->make(['stored' => $stored]);
        $h['report']->run();
        $urls = array_column($this->calls, 'url');
        self::assertTrue(self::isControlUrl($urls[0]));
        $urlByKey = [
            'debug_log' => 'https://example.test/wp-content/debug.log',
            'env_file' => 'https://example.test/' . chr(46) . 'env',
            'git_repository' => 'https://example.test/.git/HEAD',
            'uploads_listing' => 'https://example.test/wp-content/uploads/',
            'rest_user_listing' => 'https://example.test/wp-json/wp/v2/users?_fields=slug&per_page=100',
            'author_enumeration:1' => 'https://example.test/?author=1',
            'author_enumeration:2' => 'https://example.test/?author=2',
            'author_enumeration:3' => 'https://example.test/?author=3',
        ];
        foreach (ExposedFileReport::WP_CONFIG_SUFFIXES as $suffix) {
            $urlByKey['wp_config_backup:' . $suffix] = 'https://example.test/wp-config.php' . $suffix;
        }
        // The rest are sorted oldest first: last_answered_at decreases with key index.
        $expectedRest = [];
        foreach ($rest as $state) {
            $expectedRest[$state['key']] = $state['last_answered_at'];
        }
        asort($expectedRest);
        $expected = [$urlByKey['git_repository'], $urlByKey['env_file']];
        foreach (array_keys($expectedRest) as $key) {
            $expected[] = $urlByKey[$key];
        }
        self::assertSame($expected, array_slice($urls, 1, 14), 'Unanswered requests go first ordered by last attempt, then all the rest oldest answered first.');
    }

    public function testOneAnswerThrowingOrReturningAnUnusableResponseLeavesOnlyItsProbeUnverifiedAndRecordsTheRest(): void
    {
        $h = $this->make(['http' => static function (string $url, array $args): mixed {
            if (str_contains($url, '/' . chr(46) . 'env')) {
                throw new RuntimeException('parser failure');
            }

            return self::resp(404, '');
        }]);
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $h['report']->run());
        $snapshot = $h['report']->lastSnapshot();
        self::assertNotNull($snapshot);
        self::assertSame('unverified', self::probe($snapshot, ExposedFileReport::PROBE_ENV_FILE)['status']);
        self::assertSame('transport', self::probe($snapshot, ExposedFileReport::PROBE_ENV_FILE)['reason']);
        self::assertSame('not_exposed', self::probe($snapshot, ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        self::assertSame('not_exposed', self::probe($snapshot, ExposedFileReport::PROBE_GIT_REPOSITORY)['status']);
        self::assertSame(14, count($snapshot['requests']));
    }

    public function testSlowSiteAtThreeSecondsReachesEveryRequestWithinThreeRunsAndShowsLastSeenExposedNotCurrent(): void
    {
        $h = $this->make();
        $control = $h['control'];
        $control->now = 1000;
        $control->http = static function (string $url, array $args) use ($control): mixed {
            $control->now += 3;
            if ((int) $args['timeout'] < 3) {
                return self::wpError('cURL error 28: Operation timed out');
            }
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[]', ['Content-Type' => 'application/json']);
            }
            if (str_ends_with($url, '/debug.log')) {
                return self::resp(200, "PHP Warning: slow\n", ['Content-Type' => 'text/plain']);
            }

            return self::resp(404, '');
        };

        self::assertSame(ExposedFileReport::RUN_PARTIAL, $h['report']->run());
        self::assertSame('exposed', self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        $firstSnapshot = $h['report']->lastSnapshot();
        $firstDebug = self::probe($firstSnapshot, ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertGreaterThan(0, $firstDebug['last_exposed_at']);
        $lastSeenDate = gmdate('Y-m-d H:i:s T', (int) $firstDebug['last_exposed_at']);

        self::assertContains($h['report']->run(), [ExposedFileReport::RUN_PARTIAL, ExposedFileReport::RUN_UNAVAILABLE]);
        $secondSnapshot = $h['report']->lastSnapshot();
        $debug = self::probe($secondSnapshot, ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertSame('unverified', $debug['status'], 'A probe not reached again is never current exposed.');
        self::assertSame($firstDebug['last_exposed_at'], $debug['last_exposed_at']);
        $health = (new SiteHealthDiagnostics(exposedFileReport: $h['report']))->exposedFiles();
        self::assertSame('recommended', $health['status']);
        self::assertStringContainsString('last seen exposed on ' . $lastSeenDate, $health['description']);
        self::assertStringContainsString('not current', $health['description']);

        $reached = false;
        $runs = 2;
        while ($runs < 5 && ! $reached) {
            ++$runs;
            $status = $h['report']->run();
            self::assertContains($status, [ExposedFileReport::RUN_CHECKED, ExposedFileReport::RUN_PARTIAL]);
            $reached = true;
            foreach ($h['report']->lastSnapshot()['requests'] as $state) {
                if ($state['last_answered_at'] < 1) {
                    $reached = false;
                }
            }
        }
        self::assertTrue($reached, 'Every request is reached within a few reruns at 3 s per request.');
        self::assertLessThanOrEqual(5, $runs);
    }

    public function testPendingRequestsAreOrderedByLastAttemptSoTimingOutWpConfigDoesNotStarveGitWithinFiveRuns(): void
    {
        $h = $this->make();
        $control = $h['control'];
        $control->now = self::NOW;
        $control->http = static function (string $url, array $args) use ($control): mixed {
            if (str_contains($url, '/wp-config.php')) {
                $control->now += 5;

                return self::wpError('cURL error 28: Operation timed out');
            }
            if (str_ends_with($url, '/.git/HEAD')) {
                return self::resp(200, "ref: refs/heads/main\n");
            }

            return self::resp(404, '');
        };

        $runs = 0;
        $exposed = false;
        for ($i = 0; $i < 5; ++$i) {
            ++$runs;
            $h['report']->run();
            if ($i === 0) {
                $state = null;
                foreach ($h['report']->lastSnapshot()['requests'] as $requestState) {
                    if ($requestState['key'] === 'wp_config_backup:.bak') {
                        $state = $requestState;
                    }
                }
                self::assertIsArray($state);
                self::assertTrue($state['unanswered']);
                self::assertSame(0, $state['last_answered_at']);
                self::assertGreaterThan(0, $state['last_attempt_at'] ?? 0, 'A timed-out attempt is stored as the last attempt time.');
            }
            if (self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_GIT_REPOSITORY)['status'] === 'exposed') {
                $exposed = true;
                break;
            }
        }

        self::assertTrue($exposed, 'The public .git repository is reached even while every wp-config request times out.');
        self::assertLessThanOrEqual(5, $runs);
    }

    public function testControlSignatureOnlyCountsWhenTheControlWasAnswered2xx(): void
    {
        $notFound = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, "name=value\n");
            }
            if (str_contains($url, '/' . chr(46) . 'env')) {
                return self::resp(200, "APP_KEY=secret\n", ['Content-Type' => 'text/plain']);
            }

            return self::resp(404, '');
        }]);
        $notFound['report']->run();
        $probe = self::probe($notFound['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
        self::assertSame('exposed', $probe['status'], 'A 404 control body never discredits a signature served with 200.');

        $ok = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(200, "name=value\n", ['Content-Type' => 'text/plain']);
            }
            if (str_contains($url, '/' . chr(46) . 'env')) {
                return self::resp(200, "APP_KEY=secret\n", ['Content-Type' => 'text/plain']);
            }

            return self::resp(404, '');
        }]);
        $ok['report']->run();
        $probe = self::probe($ok['report']->lastSnapshot(), ExposedFileReport::PROBE_ENV_FILE);
        self::assertSame('unverified', $probe['status']);
        self::assertSame('control_signature', $probe['reason']);
    }

    public function testUndatedPhpLogLineBeforeHtmlDumpIsExposedButPrintedNoticeSoft404StaysNotExposed(): void
    {
        $log = $this->make(['http' => static function (string $url, array $args): mixed {
            if (str_ends_with($url, '/debug.log')) {
                return self::resp(200, "PHP Warning: boom\n<!DOCTYPE html><html><body>dump</body></html>", ['Content-Type' => 'text/html']);
            }

            return self::resp(404, '');
        }]);
        $log['report']->run();
        self::assertSame('exposed', self::probe($log['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status'], 'A raw PHP log line is log content, not noise before a doctype.');

        $soft = "<br />\n<b>Notice</b>: Undefined variable in <b>/var/www/x.php</b> on line <b>1</b><br />\n<!DOCTYPE html><html><body>name=\"viewport\"</body></html>";
        $notice = $this->make(['http' => static function (string $url, array $args) use ($soft): mixed {
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[]', ['Content-Type' => 'application/json']);
            }

            return self::resp(200, $soft, ['Content-Type' => 'text/html']);
        }]);
        $status = $notice['report']->run();
        self::assertSame(ExposedFileReport::RUN_CHECKED, $status);
        foreach ($notice['report']->lastSnapshot()['probes'] as $probe) {
            self::assertSame('not_exposed', $probe['status'], $probe['key']);
        }
        self::assertSame('good', (new SiteHealthDiagnostics(exposedFileReport: $notice['report']))->exposedFiles()['status']);
    }

    public function testCode406IsADefiniteNotExposedAnswer(): void
    {
        $h = $this->make(['http' => static function (string $url, array $args): mixed {
            if (str_ends_with($url, '/debug.log')) {
                return self::resp(406, 'not acceptable');
            }

            return self::resp(404, '');
        }]);
        self::assertSame(ExposedFileReport::RUN_CHECKED, $h['report']->run());
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertSame('not_exposed', $probe['status']);
        self::assertSame(406, $probe['http_code']);
    }

    public function testCutJsonObjectUserListReportsAtLeastN(): void
    {
        $url = 'https://example.test/wp-json/wp/v2/users?_fields=slug&per_page=100';
        $users = [];
        for ($i = 1; $i <= 300; ++$i) {
            $users[(string) $i] = ['slug' => 'user-' . str_pad((string) $i, 4, '0', STR_PAD_LEFT)];
        }
        $body = (string) json_encode((object) $users);
        self::assertGreaterThan(4096, strlen($body));
        $h = $this->make(['http' => self::only($url, self::resp(200, $body, ['Content-Type' => 'application/json']))]);
        $h['report']->run();
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_REST_USER_LISTING);
        self::assertSame('exposed', $probe['status']);
        self::assertTrue($probe['user_count_partial'], 'A cut object list is reported as at least N.');
        self::assertGreaterThan(0, $probe['user_count']);
        self::assertLessThan(300, $probe['user_count']);
    }

    public function testShortDeclaredBodyIsIncompleteUnlessASignatureProvesExposure(): void
    {
        $short = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[]', ['Content-Type' => 'application/json', 'Content-Length' => '50']);
            }
            if (str_contains($url, '?author=')) {
                return self::resp(200, '<!DOCTYPE html><html><body>No author</body></html>', ['Content-Type' => 'text/html', 'Content-Length' => '500']);
            }

            return self::resp(200, 'plain', ['Content-Type' => 'text/plain', 'Content-Length' => '50']);
        }]);
        $short['report']->run();
        foreach ($short['report']->lastSnapshot()['probes'] as $probe) {
            self::assertSame('unverified', $probe['status'], $probe['key']);
            self::assertSame('incomplete', $probe['reason'], $probe['key']);
        }

        $empty = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '', ['Content-Type' => 'application/json', 'Content-Length' => '10']);
            }
            if (str_contains($url, '?author=')) {
                return self::resp(200, '', ['Content-Type' => 'text/html', 'Content-Length' => '10']);
            }

            return self::resp(200, '', ['Content-Type' => 'text/plain', 'Content-Length' => '10']);
        }]);
        $empty['report']->run();
        foreach ($empty['report']->lastSnapshot()['probes'] as $probe) {
            self::assertSame('unverified', $probe['status'], 'Empty body with positive length: ' . $probe['key']);
            self::assertSame('incomplete', $probe['reason'], 'Empty body with positive length: ' . $probe['key']);
        }

        $signed = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            $headers = ['Content-Type' => 'text/plain', 'Content-Length' => '999'];
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[{"slug":"admin"}]', ['Content-Type' => 'application/json', 'Content-Length' => '999']);
            }
            if (str_contains($url, '?author=')) {
                return self::resp(200, '<!DOCTYPE html><html><body class="author">Jane</body></html>', ['Content-Type' => 'text/html', 'Content-Length' => '999']);
            }
            if (str_ends_with($url, '/debug.log')) {
                return self::resp(200, "PHP Warning: boom\n", $headers);
            }
            if (str_contains($url, '/' . chr(46) . 'env')) {
                return self::resp(200, "APP_KEY=secret\n", $headers);
            }
            if (str_contains($url, '/wp-config.php')) {
                return self::resp(200, "<?php\n", $headers);
            }
            if (str_ends_with($url, '/.git/HEAD')) {
                return self::resp(200, "ref: refs/heads/main\n", $headers);
            }
            if (str_contains($url, '/uploads/')) {
                return self::resp(200, '<title>Index of /</title>', $headers);
            }

            return self::resp(404, '');
        }]);
        $signed['report']->run();
        foreach ($signed['report']->lastSnapshot()['probes'] as $probe) {
            self::assertSame('exposed', $probe['status'], 'A signature in the received part wins: ' . $probe['key']);
        }
    }

    public function testLimitCutAndCompressedAnswersKeepTheirJudgement(): void
    {
        $limit = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, str_repeat('x', 4096), ['Content-Length' => '10000']))]);
        $limit['report']->run();
        self::assertSame('not_exposed', self::probe($limit['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status'], 'A body cut on purpose at the limit is judged as before.');

        $signedBody = "PHP Warning: x\n" . str_repeat('x', 4096 - strlen("PHP Warning: x\n"));
        self::assertSame(4096, strlen($signedBody));
        $limitSigned = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, $signedBody, ['Content-Length' => '10000']))]);
        $limitSigned['report']->run();
        self::assertSame('exposed', self::probe($limitSigned['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status']);

        $below = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, str_repeat('x', 4095), ['Content-Length' => '10000']))]);
        $below['report']->run();
        $belowProbe = self::probe($below['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertSame('unverified', $belowProbe['status']);
        self::assertSame('incomplete', $belowProbe['reason']);

        $compressed = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            $headers = ['Content-Type' => 'text/plain', 'Content-Encoding' => 'gzip', 'Content-Length' => '500'];
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[]', ['Content-Type' => 'application/json', 'Content-Encoding' => 'gzip', 'Content-Length' => '500']);
            }
            if (str_contains($url, '?author=')) {
                return self::resp(200, '<!DOCTYPE html><html><body>No author</body></html>', ['Content-Type' => 'text/html', 'Content-Encoding' => 'gzip', 'Content-Length' => '500']);
            }

            return self::resp(200, 'plain', $headers);
        }]);
        $compressed['report']->run();
        foreach ($compressed['report']->lastSnapshot()['probes'] as $probe) {
            self::assertSame('not_exposed', $probe['status'], 'A decoded compressed body is not incomplete: ' . $probe['key']);
        }

        $compressedSigned = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, "PHP Warning: ok\n", ['Content-Encoding' => 'gzip', 'Content-Length' => '500']))]);
        $compressedSigned['report']->run();
        self::assertSame('exposed', self::probe($compressedSigned['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG)['status']);

        $identity = $this->make(['http' => self::only('https://example.test/wp-content/debug.log', self::resp(200, 'plain', ['Content-Encoding' => 'identity', 'Content-Length' => '500']))]);
        $identity['report']->run();
        $identityProbe = self::probe($identity['report']->lastSnapshot(), ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertSame('unverified', $identityProbe['status']);
        self::assertSame('incomplete', $identityProbe['reason']);
    }

    public function testEqualRunsAreRecordedWithWordPressWriteSemanticsWhenClockMovesBackOrStaysStill(): void
    {
        $back = $this->make(['wordpressWrite' => true]);
        $back['control']->now = self::NOW;
        self::assertSame(ExposedFileReport::RUN_CHECKED, $back['report']->run());
        self::assertSame(self::NOW, $back['report']->lastSnapshot()['checked_at']);
        $back['control']->now = self::NOW - 300;
        self::assertSame(ExposedFileReport::RUN_CHECKED, $back['report']->run(), 'A clock back 300 s with equal results is still recorded.');
        self::assertSame(self::NOW + 1, $back['report']->lastSnapshot()['checked_at']);
        self::assertSame(ExposedFileReport::RUN_CHECKED, $back['report']->run());
        self::assertSame(self::NOW + 2, $back['report']->lastSnapshot()['checked_at']);

        $same = $this->make(['wordpressWrite' => true]);
        $same['control']->now = self::NOW;
        self::assertSame(ExposedFileReport::RUN_CHECKED, $same['report']->run());
        self::assertSame(ExposedFileReport::RUN_CHECKED, $same['report']->run(), 'Two equal runs in the same second are both recorded.');
        self::assertSame(self::NOW, $same['report']->lastSnapshot()['checked_at'] - 1);

        $year = $this->make(['wordpressWrite' => true]);
        $year['control']->now = self::NOW;
        self::assertSame(ExposedFileReport::RUN_CHECKED, $year['report']->run());
        $year['control']->now = self::NOW - 365 * 86400;
        self::assertSame(ExposedFileReport::RUN_CHECKED, $year['report']->run(), 'A clock back a year with equal results is still recorded.');
        self::assertSame(self::NOW + 1, $year['report']->lastSnapshot()['checked_at']);

        $failed = $this->make(['wordpressWrite' => true]);
        $failed['control']->now = self::NOW;
        self::assertSame(ExposedFileReport::RUN_CHECKED, $failed['report']->run());
        $before = $failed['report']->lastSnapshot();
        $failed['control']->writeSucceeds = false;
        self::assertSame(ExposedFileReport::RUN_NOT_RECORDED, $failed['report']->run(), 'A real failed write is still reported as not recorded.');
        self::assertSame($before, $failed['report']->lastSnapshot());
    }

    public function testBudgetShortenedTimeoutDoesNotCountAsAttemptAtThreeAndFourPointNineSeconds(): void
    {
        foreach ([[3.0, 3], [4.9, 5]] as [$duration, $expectedRuns]) {
            $h = $this->make();
            $control = $h['control'];
            $control->now = self::NOW;
            $control->http = static function (string $url, array $args) use ($control, $duration): mixed {
                $timeout = (int) $args['timeout'];
                $control->now += min($duration, (float) $timeout);
                if ($timeout < $duration) {
                    return self::wpError('cURL error 28: Operation timed out');
                }
                if (self::isControlUrl($url)) {
                    return self::resp(404, '');
                }

                return self::resp(404, '');
            };

            $this->calls = [];
            $h['report']->run();
            $first = $h['report']->lastSnapshot();
            self::assertNotNull($first);
            $clippedKey = $duration === 3.0 ? 'wp_config_backup:.save' : 'wp_config_backup:.old';
            $clipped = null;
            foreach ($first['requests'] as $state) {
                if ($state['key'] === $clippedKey) {
                    $clipped = $state;
                }
            }
            self::assertIsArray($clipped);
            self::assertTrue($clipped['unanswered'], $duration . 's clipped request is unverified.');
            self::assertSame(0, $clipped['last_attempt_at'], $duration . 's clipped timeout does not count as an attempt.');
            $wpConfig = self::probe($first, ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
            self::assertSame('unverified', $wpConfig['status'], $duration . 's');
            self::assertSame('timeout', $wpConfig['reason'], $duration . 's');

            $this->calls = [];
            $h['report']->run();
            $secondUrls = array_column($this->calls, 'url');
            self::assertTrue(self::isControlUrl($secondUrls[0]));
            self::assertSame('https://example.test/wp-config.php' . substr($clippedKey, strpos($clippedKey, ':') + 1), $secondUrls[1], 'The clipped request keeps its place in the queue.');

            $runs = 2;
            while ($runs < 8) {
                $answered = true;
                foreach ($h['report']->lastSnapshot()['requests'] as $state) {
                    if ($state['last_answered_at'] < 1) {
                        $answered = false;
                        break;
                    }
                }
                if ($answered) {
                    break;
                }
                ++$runs;
                $h['report']->run();
            }
            self::assertSame($expectedRuns, $runs, $duration . ' s per request');
            foreach ($h['report']->lastSnapshot()['requests'] as $state) {
                self::assertGreaterThan(0, $state['last_answered_at'], $duration . 's: ' . $state['key']);
            }
        }
    }

    public function testClockMovingBackwardsDoesNotDiscardTheRunAndClampsTimes(): void
    {
        $h = $this->make();
        $control = $h['control'];
        $control->now = self::NOW;
        $control->http = static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_ends_with($url, '/debug.log')) {
                return self::resp(200, "PHP Warning: first\n");
            }

            return self::resp(404, '');
        };
        self::assertSame(ExposedFileReport::RUN_CHECKED, $h['report']->run());
        $first = $h['report']->lastSnapshot();
        self::assertNotNull($first);
        self::assertSame(self::NOW, self::probe($first, ExposedFileReport::PROBE_DEBUG_LOG)['last_exposed_at']);

        $control->now = self::NOW - 100;
        $control->http = static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }

            return self::wpError('cURL error 28: Operation timed out');
        };
        $status = $h['report']->run();
        self::assertContains($status, [ExposedFileReport::RUN_PARTIAL, ExposedFileReport::RUN_UNAVAILABLE]);
        $snapshot = $h['report']->lastSnapshot();
        self::assertNotNull($snapshot);
        self::assertGreaterThanOrEqual(self::NOW, (int) $snapshot['checked_at'], 'checked_at is clamped when the clock moved backwards.');
        foreach ($snapshot['requests'] as $state) {
            self::assertGreaterThanOrEqual(0, $state['last_answered_at'], $state['key']);
            self::assertGreaterThanOrEqual($state['last_answered_at'], $state['last_attempt_at'], $state['key']);
            self::assertTrue($state['last_exposed_at'] === 0 || $state['last_exposed_at'] === $state['last_answered_at'], $state['key']);
            if (! $state['unanswered']) {
                self::assertSame($state['last_answered_at'], $state['last_attempt_at'], $state['key']);
            }
        }
        $debug = self::probe($snapshot, ExposedFileReport::PROBE_DEBUG_LOG);
        self::assertSame('unverified', $debug['status']);
        self::assertSame(self::NOW, $debug['last_exposed_at']);
    }

    public function testAuthorLanguageHomeRedirectBelowSubdirectoryBaseCountsAsHome(): void
    {
        $inside = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_contains($url, '?author=')) {
                return self::resp(302, '', ['Location' => '/blog/es/']);
            }

            return self::resp(404, '');
        }]);
        $inside['control']->home = 'https://example.test/blog';
        $inside['report']->run();
        self::assertSame('not_exposed', self::probe($inside['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION)['status']);

        $outside = $this->make(['http' => static function (string $url, array $args): mixed {
            if (self::isControlUrl($url)) {
                return self::resp(404, '');
            }
            if (str_contains($url, '?author=')) {
                return self::resp(302, '', ['Location' => '/es/']);
            }

            return self::resp(404, '');
        }]);
        $outside['control']->home = 'https://example.test/blog';
        $outside['report']->run();
        $probe = self::probe($outside['report']->lastSnapshot(), ExposedFileReport::PROBE_AUTHOR_ENUMERATION);
        self::assertSame('unverified', $probe['status']);
        self::assertSame('redirect', $probe['reason']);
    }

    public function testCurlError77IsTransportNotBlockedWhileCurlError7RemainsBlocked(): void
    {
        foreach ([
            'cURL error 77: error setting certificate verify locations' => 'transport',
            'cURL error 7: Failed to connect to 127.0.0.1 port 1' => 'blocked',
        ] as $message => $expectedReason) {
            $h = $this->make(['http' => static fn (string $url, array $args): mixed => self::wpError($message)]);
            $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            self::assertNotNull($snapshot);
            foreach ($snapshot['probes'] as $probe) {
                self::assertSame('unverified', $probe['status'], $message . ': ' . $probe['key']);
                self::assertSame($expectedReason, $probe['reason'], $message . ': ' . $probe['key']);
            }
        }
    }

    public function testTransportErrorsTimeoutsAndBlockedLoopbackAreUnverifiedNeverNotExposed(): void
    {
        foreach ([
            'timeout' => [self::wpError('cURL error 28: Operation timed out after 5000 milliseconds'), 'timeout'],
            'blocked' => [self::wpError('The loopback request was blocked by the host'), 'blocked'],
            'transport' => [self::wpError('cURL error 6: Could not resolve host'), 'transport'],
            'exception' => [new \RuntimeException('socket closed CANARY_SECRET'), 'transport'],
            'null' => [null, 'transport'],
            'missing code' => [['headers' => [], 'body' => ''], 'transport'],
        ] as $label => [$response, $expectedReason]) {
            $h = $this->make(['http' => static fn (string $url, array $args): mixed => $response]);
            $status = $h['report']->run();
            $snapshot = $h['report']->lastSnapshot();
            self::assertSame(ExposedFileReport::RUN_UNAVAILABLE, $status, $label);
            foreach ($snapshot['probes'] as $probe) {
                self::assertSame('unverified', $probe['status'], $label . ': ' . $probe['key']);
                self::assertSame($expectedReason, $probe['reason'], $label . ': ' . $probe['key']);
                self::assertSame(0, $probe['http_code'], $label . ': ' . $probe['key']);
            }
            self::assertStringNotContainsString('CANARY_SECRET', serialize($snapshot));
        }
    }

    public function testOneTimeoutDoesNotHideOtherFindingsAndContinuesWithinTheBudget(): void
    {
        $h = $this->make();
        $h['control']->now = self::NOW;
        $h['control']->http = function (string $url, array $args) use ($h): mixed {
            if (str_ends_with($url, '/.env')) {
                $h['control']->now = self::NOW + 5;

                return self::wpError('cURL error 28: Operation timed out');
            }
            if ($url === 'https://example.test/wp-content/debug.log') {
                return self::resp(200, "PHP Warning: leaked\n");
            }
            if ($url === 'https://example.test/wp-config.php.old') {
                return self::resp(200, "define('DB_NAME', 'x');\n");
            }

            return self::resp(404, 'not found', ['Content-Type' => 'text/html']);
        };

        $status = $h['report']->run();
        $snapshot = $h['report']->lastSnapshot();

        self::assertSame(ExposedFileReport::RUN_PARTIAL, $status);
        self::assertSame('exposed', self::probe($snapshot, ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        self::assertSame('exposed', self::probe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP)['status']);
        self::assertSame(['.old'], self::probe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP)['suffixes']);
        self::assertSame('unverified', self::probe($snapshot, ExposedFileReport::PROBE_ENV_FILE)['status']);
        self::assertSame('timeout', self::probe($snapshot, ExposedFileReport::PROBE_ENV_FILE)['reason']);
        self::assertSame('not_exposed', self::probe($snapshot, ExposedFileReport::PROBE_GIT_REPOSITORY)['status']);
    }

    public function testWpConfigTimeoutWithAnotherSuffixExposedKeepsTheFinding(): void
    {
        $base = 'https://example.test/wp-config.php';
        $h = $this->make(['http' => static function (string $url, array $args) use ($base): mixed {
            if ($url === $base . '.bak') {
                return self::resp(200, "DB_NAME='x';\n");
            }
            if ($url === $base . '.old') {
                return self::wpError('cURL error 28: timed out');
            }

            return self::resp(404, '');
        }]);

        $status = $h['report']->run();

        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('exposed', $probe['status'], 'An exposed suffix is not hidden by another suffix timing out.');
        self::assertSame(['.bak'], $probe['suffixes']);
        self::assertSame(['.old'], $probe['unchecked_suffixes'], 'The suffix that could not be checked is shown beside the finding.');
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $status);
    }

    public function testRunBudgetMarksUnreachedProbesUnverifiedWithReasonBudgetAndNeverNotExposed(): void
    {
        $h = $this->make();
        $h['control']->now = self::NOW;
        $h['control']->http = function (string $url, array $args) use ($h): mixed {
            if ($url === 'https://example.test/wp-content/debug.log') {
                $h['control']->now = self::NOW + 25;

                return self::resp(200, "PHP Notice: first\n");
            }

            return self::resp(200, '', ['Content-Type' => 'text/plain']);
        };

        $status = $h['report']->run();
        $snapshot = $h['report']->lastSnapshot();

        self::assertSame(ExposedFileReport::RUN_PARTIAL, $status);
        self::assertCount(2, $this->calls, 'The control plus the first probe; no request is made after the 20-second budget is spent.');
        self::assertSame('exposed', self::probe($snapshot, ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        foreach ($snapshot['probes'] as $probe) {
            if ($probe['key'] === ExposedFileReport::PROBE_DEBUG_LOG) {
                continue;
            }
            self::assertSame('unverified', $probe['status'], $probe['key']);
            self::assertSame('budget', $probe['reason'], $probe['key']);
        }
    }

    public function testWpConfigBudgetMidwayMarksTheProbeUnverifiedUnlessASuffixAlreadyExposed(): void
    {
        $base = 'https://example.test/wp-config.php';
        $h = $this->make();
        $h['control']->now = self::NOW;
        $h['control']->http = function (string $url, array $args) use ($h, $base): mixed {
            if ($url === $base . '.bak') {
                return self::resp(404, '');
            }
            if ($url === $base . '.old') {
                $h['control']->now = self::NOW + 25;

                return self::resp(404, '');
            }

            return self::resp(404, '');
        };
        $status = $h['report']->run();
        $snapshot = $h['report']->lastSnapshot();
        $probe = self::probe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('unverified', $probe['status']);
        self::assertSame('budget', $probe['reason']);
        self::assertSame(['.orig', '.save', '.txt', '~'], $probe['unchecked_suffixes']);
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $status);

        $exposed = $this->make();
        $exposed['control']->now = self::NOW;
        $exposed['control']->http = function (string $url, array $args) use ($exposed, $base): mixed {
            if ($url === $base . '.bak') {
                return self::resp(200, "DB_NAME='x';\n");
            }
            if ($url === $base . '.old') {
                $exposed['control']->now = self::NOW + 25;

                return self::resp(404, '');
            }

            return self::resp(404, '');
        };
        $status = $exposed['report']->run();
        $probe = self::probe($exposed['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('exposed', $probe['status']);
        self::assertSame(['.bak'], $probe['suffixes']);
        self::assertSame(['.orig', '.save', '.txt', '~'], $probe['unchecked_suffixes']);
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $status);
    }

    public function testRerunChecksEverythingAgainPendingFirstAndDeletedExposureDoesNotLinger(): void
    {
        $h = $this->make();
        $h['control']->now = self::NOW;
        $control = $h['control'];
        $control->phase = 1;
        $control->http = function (string $url, array $args) use ($control): mixed {
            if ($control->phase === 1) {
                if (str_ends_with($url, '/debug.log')) {
                    return self::resp(200, "PHP Warning: exposed\n");
                }
                if (str_contains($url, '/' . chr(46) . 'env')) {
                    return self::wpError('cURL error 28: timed out');
                }

                return self::resp(404, '');
            }
            if ($control->phase === 3 && str_ends_with($url, '/.git/HEAD')) {
                return self::resp(200, "ref: refs/heads/main\n");
            }

            return self::resp(404, '');
        };

        $first = $h['report']->run();
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $first);
        $snapshot = $h['report']->lastSnapshot();
        self::assertSame('exposed', self::probe($snapshot, ExposedFileReport::PROBE_DEBUG_LOG)['status']);
        self::assertSame('unverified', self::probe($snapshot, ExposedFileReport::PROBE_ENV_FILE)['status']);
        self::assertSame(self::NOW, $snapshot['checked_at']);

        $this->calls = [];
        $control->phase = 2;
        $control->now = self::NOW + 50;
        $second = $h['report']->run();
        self::assertSame(ExposedFileReport::RUN_CHECKED, $second);
        $snapshot = $h['report']->lastSnapshot();
        self::assertSame(self::NOW + 50, $snapshot['checked_at']);
        self::assertSame('not_exposed', self::probe($snapshot, ExposedFileReport::PROBE_DEBUG_LOG)['status'], 'A deleted file is not shown with the previous run exposure.');
        self::assertSame('not_exposed', self::probe($snapshot, ExposedFileReport::PROBE_ENV_FILE)['status']);
        $urls = array_column($this->calls, 'url');
        self::assertTrue(self::isControlUrl($urls[0]));
        self::assertStringContainsString('/.env', $urls[1], 'The previous unverified probe goes first.');
        self::assertContains('https://example.test/wp-content/debug.log', $urls, 'The rerun checks answered probes again.');
        self::assertContains('https://example.test/wp-content/uploads/', $urls);

        // The pending probe order comes first when the previous unverified probe is env_file.
        $h2 = $this->make();
        $h2['control']->now = self::NOW;
        $c2 = $h2['control'];
        $c2->phase = 1;
        $c2->http = function (string $url, array $args) use ($c2): mixed {
            if ($c2->phase === 1 && str_contains($url, '/' . chr(46) . 'env')) {
                return self::wpError('cURL error 28: timed out');
            }
            if ($c2->phase === 1 && str_ends_with($url, '/debug.log')) {
                return self::resp(200, "PHP Warning: exposed\n");
            }
            if ($c2->phase === 3 && str_ends_with($url, '/.git/HEAD')) {
                return self::resp(200, "ref: refs/heads/main\n");
            }

            return self::resp(404, '');
        };
        $h2['report']->run();
        $this->calls = [];
        $c2->phase = 2;
        $c2->now = self::NOW + 60;
        $h2['report']->run();
        $urls = array_column($this->calls, 'url');
        self::assertTrue(self::isControlUrl($urls[0]));
        self::assertStringContainsString('/.env', $urls[1], 'A previous unverified probe goes first.');
        self::assertContains('https://example.test/wp-content/debug.log', $urls, 'Everything is checked again.');

        $this->calls = [];
        $c2->phase = 3;
        $c2->now = self::NOW + 120;
        $third = $h2['report']->run();
        self::assertSame(ExposedFileReport::RUN_CHECKED, $third);
        $probe = self::probe($h2['report']->lastSnapshot(), ExposedFileReport::PROBE_GIT_REPOSITORY);
        self::assertSame('exposed', $probe['status'], 'A newly exposed probe in a rerun is shown.');
    }

    public function testRerunWpConfigChecksAllSuffixesAgainPendingSuffixesFirstAndDropsDeletedSuffix(): void
    {
        $base = 'https://example.test/wp-config.php';
        $h = $this->make();
        $h['control']->now = self::NOW;
        $control = $h['control'];
        $control->phase = 1;
        $control->http = function (string $url, array $args) use ($control, $base): mixed {
            if ($control->phase === 1 && $url === $base . '.bak') {
                $control->now = self::NOW + 25;

                return self::resp(200, "DB_NAME='x';\n");
            }

            return self::resp(404, '');
        };
        $first = $h['report']->run();
        self::assertSame(ExposedFileReport::RUN_PARTIAL, $first);
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame(['.bak'], $probe['suffixes']);
        self::assertSame(['.old', '.orig', '.save', '.txt', '~'], $probe['unchecked_suffixes']);

        $this->calls = [];
        $control->phase = 2;
        $control->now = self::NOW + 100;
        $second = $h['report']->run();
        self::assertSame(ExposedFileReport::RUN_CHECKED, $second);
        $urls = array_column($this->calls, 'url');
        self::assertTrue(self::isControlUrl($urls[0]));
        self::assertSame($base . '.old', $urls[1], 'The previously unchecked suffix goes first.');
        self::assertContains($base . '.bak', $urls, 'Every suffix is checked again.');
        $probe = self::probe($h['report']->lastSnapshot(), ExposedFileReport::PROBE_WP_CONFIG_BACKUP);
        self::assertSame('not_exposed', $probe['status'], 'A deleted exposed suffix does not linger.');
        self::assertSame([], $probe['suffixes']);
        self::assertSame([], $probe['unchecked_suffixes']);
    }

    public function testSecretsHeadersBodiesAndHostileMessagesNeverReachTheSnapshotOrReturnValue(): void
    {
        $canaries = [
            'CANARY_ENV_VALUE_918273',
            'CANARY_WP_DB_PASSWORD_445566',
            'CANARY_DEBUG_LINE_778899',
            'CANARY_USER_SLUG_112233',
            'CANARY_HEADER_554433',
            'CANARY_ERROR_MESSAGE_667788',
        ];
        $h = $this->make(['http' => static function (string $url, array $args) use ($canaries): mixed {
            $headers = ['Content-Type' => 'text/plain', 'X-Secret' => $canaries[4], 'Location' => 'https://elsewhere.test/' . $canaries[4]];
            if (str_ends_with($url, '/debug.log')) {
                return self::resp(200, 'PHP Fatal error: ' . $canaries[2] . "\n", $headers);
            }
            if (str_ends_with($url, '/.env')) {
                return self::resp(200, 'APP_KEY=' . $canaries[0] . "\n", $headers);
            }
            if (str_contains($url, '/wp-config.php')) {
                return self::resp(200, "DB_PASSWORD='" . $canaries[1] . "';\n", $headers);
            }
            if (str_contains($url, '/wp/v2/users')) {
                return self::resp(200, '[{"slug":"' . $canaries[3] . '","name":"x"}]', $headers);
            }
            if (str_contains($url, '?author=1')) {
                return self::resp(302, '', $headers);
            }

            return self::wpError('transport failed: ' . $canaries[5]);
        }]);

        $status = $h['report']->run();
        $snapshot = $h['report']->lastSnapshot();
        $serialized = serialize($snapshot);
        $encoded = (string) json_encode($snapshot);

        self::assertIsString($status);
        self::assertIsArray($snapshot);
        foreach ($canaries as $canary) {
            self::assertStringNotContainsString($canary, $serialized);
            self::assertStringNotContainsString($canary, $encoded);
            self::assertStringNotContainsString($canary, (string) $status);
        }
        self::assertSame(
            ['schema', 'checked_at', 'requests', 'probes'],
            array_keys($snapshot),
        );
        self::assertSame(
            ExposedFileReport::PROBE_KEYS,
            array_column($snapshot['probes'], 'key'),
        );
        foreach ($snapshot['probes'] as $probe) {
            self::assertContains($probe['status'], ['exposed', 'not_exposed', 'unverified']);
            self::assertLessThanOrEqual(599, $probe['http_code']);
            self::assertSame([], array_filter(array_keys($probe), static fn (string $key): bool => str_contains(strtolower($key), 'body') || str_contains(strtolower($key), 'header') || str_contains(strtolower($key), 'secret') || str_contains(strtolower($key), 'location')));
        }
    }

    public function testSnapshotReadsBackValidatedAndAMalformedStoredValueReadsAsAbsent(): void
    {
        $h = $this->make(['http' => self::responsesOr404([
            'https://example.test/wp-content/debug.log' => self::resp(404, ''),
        ])]);
        $status = $h['report']->run();
        self::assertSame(ExposedFileReport::RUN_CHECKED, $status);
        $snapshot = $h['report']->lastSnapshot();
        self::assertNotNull($snapshot);
        self::assertSame($this->store[ExposedFileReport::SNAPSHOT_OPTION_NAME], $snapshot, 'The default validator accepts what the run stores.');

        self::assertSame(4, $snapshot['schema']);
        self::assertSame(ExposedFileReport::REQUEST_KEYS, array_column($snapshot['requests'], 'key'));
        foreach ($snapshot['probes'] as $probe) {
            self::assertArrayHasKey('last_exposed_at', $probe);
            if ($probe['key'] === ExposedFileReport::PROBE_WP_CONFIG_BACKUP) {
                self::assertArrayHasKey('unchecked_suffixes', $probe);
                self::assertArrayHasKey('unchecked_reasons', $probe);
            }
            if ($probe['key'] === ExposedFileReport::PROBE_REST_USER_LISTING) {
                self::assertArrayHasKey('user_count_partial', $probe);
            }
        }

        foreach ([
            'missing' => null,
            'wrong schema' => ['schema' => 99, 'checked_at' => self::NOW, 'requests' => $snapshot['requests'], 'probes' => $snapshot['probes']],
            'missing requests' => ['schema' => 4, 'checked_at' => self::NOW, 'probes' => $snapshot['probes']],
            'malformed request state' => ['schema' => 4, 'checked_at' => self::NOW, 'requests' => array_merge([['key' => 'debug_log', 'unanswered' => true, 'last_answered_at' => -1, 'last_exposed_at' => 0, 'last_attempt_at' => 0]], array_slice($snapshot['requests'], 1)), 'probes' => $snapshot['probes']],
            'bad last attempt' => ['schema' => 4, 'checked_at' => self::NOW, 'requests' => array_merge([['key' => 'debug_log', 'unanswered' => true, 'last_answered_at' => 0, 'last_exposed_at' => 0, 'last_attempt_at' => -1]], array_slice($snapshot['requests'], 1)), 'probes' => $snapshot['probes']],
            'missing probe' => ['schema' => 4, 'checked_at' => self::NOW, 'requests' => $snapshot['requests'], 'probes' => array_slice($snapshot['probes'], 0, 1)],
            'duplicate probe' => ['schema' => 4, 'checked_at' => self::NOW, 'requests' => $snapshot['requests'], 'probes' => array_merge($snapshot['probes'], [$snapshot['probes'][0]])],
            'secret field' => ['schema' => 4, 'checked_at' => self::NOW, 'requests' => $snapshot['requests'], 'probes' => $snapshot['probes'], 'body' => 'CANARY'],
            'unknown reason' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_ENV_FILE, ['status' => 'unverified', 'reason' => 'made_up']),
            'reason on clean' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_ENV_FILE, ['reason' => 'transport']),
            'unknown suffix' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP, ['status' => 'exposed', 'suffixes' => ['.php'], 'http_code' => 200]),
            'unknown unchecked suffix' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP, ['status' => 'exposed', 'suffixes' => ['.bak'], 'unchecked_suffixes' => ['.php'], 'unchecked_reasons' => ['.php' => 'budget'], 'http_code' => 200]),
            'overlapping suffix lists' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP, ['status' => 'exposed', 'suffixes' => ['.bak'], 'unchecked_suffixes' => ['.bak'], 'unchecked_reasons' => ['.bak' => 'budget'], 'http_code' => 200]),
            'missing unchecked reason' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP, ['status' => 'unverified', 'reason' => 'budget', 'unchecked_suffixes' => ['.bak'], 'unchecked_reasons' => []]),
            'exposed without suffix' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_WP_CONFIG_BACKUP, ['status' => 'exposed', 'suffixes' => [], 'unchecked_suffixes' => [], 'unchecked_reasons' => [], 'http_code' => 200]),
            'rest count on clean' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_REST_USER_LISTING, ['status' => 'not_exposed', 'user_count' => 2]),
            'rest exposed zero' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_REST_USER_LISTING, ['status' => 'exposed', 'user_count' => 0, 'http_code' => 200]),
            'rest partial on clean' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_REST_USER_LISTING, ['status' => 'not_exposed', 'user_count' => 0, 'user_count_partial' => true]),
            'bad code' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_ENV_FILE, ['http_code' => 700]),
            'bad last exposed' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_ENV_FILE, ['last_exposed_at' => -1]),
            'html in body-like key' => self::mutateProbe($snapshot, ExposedFileReport::PROBE_ENV_FILE, ['body' => 'CANARY']),
        ] as $label => $stored) {
            $h = $this->make(['stored' => $stored]);
            self::assertNull($h['report']->lastSnapshot(), $label);
        }

        // Only the current schema exists; snapshots of earlier unreleased shapes are ignored.
        foreach ([1, 2, 3] as $oldSchema) {
            $legacy = $snapshot;
            $legacy['schema'] = $oldSchema;
            self::assertNull($this->make(['stored' => $legacy])['report']->lastSnapshot(), 'schema ' . $oldSchema);
        }
    }

    public function testAWriteFailureOrASnapshotThatDoesNotReadBackIsNotRecorded(): void
    {
        $http = self::responsesOr404([]);
        $failed = $this->make(['http' => $http, 'writeSucceeds' => false]);
        self::assertSame(ExposedFileReport::RUN_NOT_RECORDED, $failed['report']->run());
        self::assertArrayNotHasKey(ExposedFileReport::SNAPSHOT_OPTION_NAME, $this->store);

        // Write claims success but the stored value is corrupt or absent on read-back.
        $this->store = [];
        $calls = 0;
        $unreadable = new ExposedFileReport(
            httpGet: static function (string $url, array $args) use (&$calls): mixed {
                ++$calls;

                return self::resp(404, '');
            },
            homeUrl: static fn (string $path = ''): string => 'https://example.test' . $path,
            contentUrl: static fn (string $path = ''): string => 'https://example.test/wp-content/' . ltrim($path, '/'),
            restUrl: static fn (string $path = ''): string => 'https://example.test/wp-json/' . ltrim($path, '/'),
            uploadsUrl: static fn (): string => 'https://example.test/wp-content/uploads',
            clock: static fn (): int => self::NOW,
            readOption: static fn (): mixed => ['schema' => 99],
            writeOption: static fn (array $value): bool => true,
            pluginVersion: static fn (): string => '9.9.9',
            sslVerify: static fn (string $url): bool => true,
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );
        self::assertSame(ExposedFileReport::RUN_NOT_RECORDED, $unreadable->run());
        self::assertGreaterThan(0, $calls);
    }

    public function testLockPreventsOverlappingRunsAndAStaleLockIsReplaced(): void
    {
        $busy = $this->make([
            'lockRead' => static fn (string $name): mixed => 'held-token-' . self::NOW,
        ]);
        self::assertSame(ExposedFileReport::RUN_BUSY, $busy['report']->run());
        self::assertSame(0, count($this->calls), 'A busy run makes no probe.');
        self::assertArrayNotHasKey(ExposedFileReport::SNAPSHOT_OPTION_NAME, $this->store);

        $staleReleased = [];
        $stale = $this->make([
            'lockRead' => static fn (string $name): mixed => 'old-token-' . (self::NOW - 601),
            'lockRelease' => static function (string $name, string $token) use (&$staleReleased): bool {
                $staleReleased[] = [$name, $token];

                return true;
            },
        ]);
        $status = $stale['report']->run();
        self::assertSame(ExposedFileReport::RUN_CHECKED, $status);
        self::assertContains([ExposedFileReport::LOCK_OPTION, 'old-token-' . (self::NOW - 601)], $staleReleased, 'The stale lock is released before the new run acquires its own.');
        self::assertCount(15, $this->calls);
        self::assertNotNull($stale['report']->lastSnapshot());
    }

    public function testDefaultWriterStoresTheSnapshotNonAutoloaded(): void
    {
        unset($GLOBALS['bastion_kv_option_writes']);
        $report = new ExposedFileReport(
            httpGet: static fn (string $url, array $args): mixed => self::resp(404, ''),
            homeUrl: static fn (string $path = ''): string => 'https://example.test' . $path,
            contentUrl: static fn (string $path = ''): string => 'https://example.test/wp-content/' . ltrim($path, '/'),
            restUrl: static fn (string $path = ''): string => 'https://example.test/wp-json/' . ltrim($path, '/'),
            uploadsUrl: static fn (): string => 'https://example.test/wp-content/uploads',
            clock: static fn (): int => self::NOW,
            pluginVersion: static fn (): string => '9.9.9',
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );

        // The test suite supplies update_option from KnownVulnerabilityReportTest.
        $report->run();
        self::assertNotNull($GLOBALS['bastion_kv_option_writes'] ?? null);
        $snapshotWrite = null;
        foreach ($GLOBALS['bastion_kv_option_writes'] as $write) {
            if (($write['name'] ?? null) === ExposedFileReport::SNAPSHOT_OPTION_NAME) {
                $snapshotWrite = $write;
                break;
            }
        }
        self::assertIsArray($snapshotWrite, 'The snapshot option was not written.');
        self::assertFalse($snapshotWrite['autoload'], 'The snapshot option must not be autoloaded.');
    }

    /**
     * @param array<string, mixed> $options
     * @return array{report: ExposedFileReport, control: object}
     */
    private function make(array $options = []): array
    {
        $this->store = [];
        if (array_key_exists('stored', $options)) {
            $this->store[ExposedFileReport::SNAPSHOT_OPTION_NAME] = $options['stored'];
        }
        $this->calls = [];

        $control = (object) [
            'http' => $options['http'] ?? self::responsesOr404([]),
            'now' => self::NOW,
            'pluginVersion' => '9.9.9',
            'sslVerify' => true,
            'home' => 'https://example.test',
            'site' => 'https://example.test',
            'content' => 'https://example.test/wp-content',
            'uploads' => 'https://example.test/wp-content/uploads',
            'rest' => 'https://example.test/wp-json',
            'authorBase' => 'author',
            'writeSucceeds' => $options['writeSucceeds'] ?? true,
            'wordpressWrite' => $options['wordpressWrite'] ?? false,
            'lockHeld' => $options['lockHeld'] ?? false,
            'lockAcquire' => $options['lockAcquire'] ?? true,
            'lockRead' => $options['lockRead'] ?? false,
            'lockRelease' => $options['lockRelease'] ?? false,
        ];
        $store = &$this->store;
        $calls = &$this->calls;

        $report = new ExposedFileReport(
            httpGet: static function (string $url, array $args) use (&$calls, $control): mixed {
                $calls[] = ['url' => $url, 'args' => $args];

                return ($control->http)($url, $args);
            },
            homeUrl: static fn (string $path = ''): string => rtrim((string) $control->home, '/') . $path,
            contentUrl: static fn (string $path = ''): string => rtrim((string) $control->content, '/') . '/' . ltrim($path, '/'),
            restUrl: static fn (string $path = ''): string => rtrim((string) $control->rest, '/') . '/' . ltrim($path, '/'),
            uploadsUrl: static fn (): string => (string) $control->uploads,
            clock: static fn (): int => (int) $control->now,
            readOption: static function () use (&$store): mixed {
                return $store[ExposedFileReport::SNAPSHOT_OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store, $control): bool {
                if (! $control->writeSucceeds) {
                    return false;
                }
                if ($control->wordpressWrite
                    && array_key_exists(ExposedFileReport::SNAPSHOT_OPTION_NAME, $store)
                    && $store[ExposedFileReport::SNAPSHOT_OPTION_NAME] === $value) {
                    return false;
                }
                $store[ExposedFileReport::SNAPSHOT_OPTION_NAME] = $value;

                return true;
            },
            pluginVersion: static fn (): string => (string) $control->pluginVersion,
            sslVerify: static fn (string $url): bool => (bool) $control->sslVerify,
            authorBase: static fn (): string => (string) $control->authorBase,
            lockAcquire: static function (string $name, string $token) use ($control): bool {
                if (is_callable($control->lockAcquire)) {
                    return (bool) ($control->lockAcquire)($name, $token);
                }

                return (bool) $control->lockAcquire;
            },
            lockRead: static function (string $name) use ($control): mixed {
                if (is_callable($control->lockRead)) {
                    return ($control->lockRead)($name);
                }

                return $control->lockRead;
            },
            lockRelease: static function (string $name, string $token) use ($control): bool {
                if (is_callable($control->lockRelease)) {
                    return (bool) ($control->lockRelease)($name, $token);
                }

                return (bool) $control->lockRelease;
            },
        );

        return ['report' => $report, 'control' => $control];
    }

    /** @return array<string, mixed> */
    private static function resp(int $code, string $body = '', array $headers = []): array
    {
        return ['response' => ['code' => $code], 'headers' => $headers, 'body' => $body];
    }

    private static function wpError(string $message): object
    {
        return new class ($message) {
            public function __construct(private string $message)
            {
            }

            public function get_error_message(): string
            {
                return $this->message;
            }
        };
    }

    /** @param array<string, mixed> $responses */
    private static function responsesOr404(array $responses): callable
    {
        return static function (string $url, array $args) use ($responses): mixed {
            if (isset($responses[$url])) {
                return $responses[$url];
            }

            return self::resp(404, '<!DOCTYPE html><html><body>Not found</body></html>', ['Content-Type' => 'text/html']);
        };
    }

    /** @param array<string, mixed> $response */
    private static function only(string $url, array $response): callable
    {
        return self::responsesOr404([$url => $response]);
    }

    private static function isControlUrl(string $url): bool
    {
        return preg_match('~^https?://(?:www\.)?(?:example\.test|127\.0\.0\.1)(?::\d+)?/(?:blog/)?cerrojo-missing-[0-9a-f]+$~', $url) === 1;
    }

    /** @param array<string, mixed> $snapshot
     *  @return array<string, mixed>
     */
    private static function probe(array $snapshot, string $key): array
    {
        foreach ($snapshot['probes'] as $probe) {
            if ($probe['key'] === $key) {
                return $probe;
            }
        }

        self::fail('Missing probe: ' . $key);
    }

    /**
     * @param array<string, mixed> $snapshot
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    private static function mutateProbe(array $snapshot, string $key, array $changes): array
    {
        foreach ($snapshot['probes'] as $index => $probe) {
            if ($probe['key'] === $key) {
                $snapshot['probes'][$index] = array_merge($probe, $changes);
            }
        }

        return $snapshot;
    }
}
}
