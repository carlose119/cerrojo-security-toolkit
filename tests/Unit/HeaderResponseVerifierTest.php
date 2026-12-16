<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Security\HeaderResponseVerifier;
use PHPUnit\Framework\TestCase;

final class HeaderResponseVerifierTest extends TestCase
{
    public function testOneRequestUsesTheFixedHomeUrlAndBoundedTransportArguments(): void
    {
        $calls = [];
        $verifier = $this->verifier(
            static function (string $url, array $args) use (&$calls): array {
                $calls[] = ['url' => $url, 'args' => $args];

                return ['response' => ['code' => 200], 'headers' => []];
            },
        );

        $result = $verifier->verify(['X-Content-Type-Options' => 'nosniff']);

        self::assertCount(1, $calls);
        self::assertSame('https://example.test/', $calls[0]['url']);
        self::assertSame(['timeout', 'redirection', 'sslverify', 'user-agent'], array_keys($calls[0]['args']));
        self::assertSame(10, $calls[0]['args']['timeout']);
        self::assertSame(0, $calls[0]['args']['redirection']);
        self::assertTrue($calls[0]['args']['sslverify']);
        self::assertStringContainsString('Cerrojo Security Toolkit/9.9.9', $calls[0]['args']['user-agent']);

        self::assertSame(['reachable', 'status', 'error', 'url', 'checked_at', 'headers'], array_keys($result));
        self::assertTrue($result['reachable']);
        self::assertSame(200, $result['status']);
        self::assertSame('', $result['error']);
        self::assertSame('https://example.test/', $result['url']);
        self::assertSame(1_700_000_000, $result['checked_at']);
    }

    public function testHeaderNamesAreComparedCaseInsensitivelyAndReportMatchesDifferentAndMissing(): void
    {
        $calls = [];
        $verifier = $this->verifier(
            static function (string $url, array $args) use (&$calls): array {
                $calls[] = ['url' => $url, 'args' => $args];

                return [
                    'response' => ['code' => 200],
                    'headers' => [
                        'x-content-type-options' => 'nosniff',
                        'REFERRER-POLICY' => 'no-referrer',
                        'X-Unrelated' => 'ignored',
                    ],
                ];
            },
        );

        $result = $verifier->verify([
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'X-Frame-Options' => 'SAMEORIGIN',
        ]);

        self::assertSame([
            'X-Content-Type-Options' => ['expected' => 'nosniff', 'observed' => 'nosniff', 'state' => 'matches'],
            'Referrer-Policy' => ['expected' => 'strict-origin-when-cross-origin', 'observed' => 'no-referrer', 'state' => 'different'],
            'X-Frame-Options' => ['expected' => 'SAMEORIGIN', 'observed' => '', 'state' => 'missing'],
        ], $result['headers']);
        self::assertCount(1, $calls);
    }

    public function testWordPressCaseInsensitiveDictionaryHeadersAreObserved(): void
    {
        $headers = new class {
            /** @return array<string, string> */
            public function getAll(): array
            {
                return ['x-content-type-options' => 'nosniff'];
            }
        };

        $verifier = $this->verifier(
            static fn (string $url, array $args): array => ['response' => ['code' => 200], 'headers' => $headers],
        );

        $result = $verifier->verify([
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'SAMEORIGIN',
        ]);

        self::assertSame('matches', $result['headers']['X-Content-Type-Options']['state']);
        self::assertSame('nosniff', $result['headers']['X-Content-Type-Options']['observed']);
        self::assertSame('missing', $result['headers']['X-Frame-Options']['state']);
    }

    public function testRedirectStatusIsReachableAndReportedWithoutFollowingIt(): void
    {
        $calls = [];
        $verifier = $this->verifier(
            static function (string $url, array $args) use (&$calls): array {
                $calls[] = ['url' => $url, 'args' => $args];

                return ['response' => ['code' => 301], 'headers' => []];
            },
        );

        $result = $verifier->verify(['X-Frame-Options' => 'SAMEORIGIN']);

        self::assertTrue($result['reachable']);
        self::assertSame(301, $result['status']);
        self::assertSame('', $result['error']);
        self::assertSame('missing', $result['headers']['X-Frame-Options']['state']);
        self::assertCount(1, $calls);
        self::assertSame(0, $calls[0]['args']['redirection']);
    }

    public function testTransportErrorIsReportedOnceAndSanitizedWithEveryHeaderMissing(): void
    {
        $calls = [];
        $verifier = $this->verifier(
            static function (string $url, array $args) use (&$calls): object {
                $calls[] = ['url' => $url, 'args' => $args];

                return new class {
                    public function get_error_message(): string
                    {
                        return "cURL error 6: Could not resolve host\n<b>detail</b>";
                    }
                };
            },
        );

        $result = $verifier->verify(['X-Frame-Options' => 'SAMEORIGIN']);

        self::assertCount(1, $calls);
        self::assertFalse($result['reachable']);
        self::assertSame(0, $result['status']);
        self::assertStringContainsString('Could not resolve host', $result['error']);
        self::assertStringNotContainsString("\n", $result['error']);
        self::assertStringNotContainsString('<b>', $result['error']);
        self::assertSame([
            'X-Frame-Options' => ['expected' => 'SAMEORIGIN', 'observed' => '', 'state' => 'missing'],
        ], $result['headers']);
    }

    public function testUnusableResponseAndThrownTransportAreBothUnreachable(): void
    {
        $unusable = $this->verifier(
            static fn (string $url, array $args): array => ['headers' => ['X-Frame-Options' => 'SAMEORIGIN']],
        )->verify(['X-Frame-Options' => 'SAMEORIGIN']);

        self::assertFalse($unusable['reachable']);
        self::assertSame(0, $unusable['status']);
        self::assertNotSame('', $unusable['error']);
        self::assertSame('missing', $unusable['headers']['X-Frame-Options']['state']);

        $thrown = $this->verifier(
            static fn (string $url, array $args): array => throw new \RuntimeException("socket closed\r\nsecond line"),
        )->verify(['X-Frame-Options' => 'SAMEORIGIN']);

        self::assertFalse($thrown['reachable']);
        self::assertSame('socket closed second line', $thrown['error']);
        self::assertSame('missing', $thrown['headers']['X-Frame-Options']['state']);
    }

    public function testResultIsBoundedInEntriesAndObservedValueLength(): void
    {
        $expected = ['X-Multi' => 'first, second'];
        for ($index = 0; $index < 100; ++$index) {
            $expected['X-Header-' . $index] = 'value-' . $index;
        }

        $result = $this->verifier(
            static fn (string $url, array $args): array => [
                'response' => ['code' => 200],
                'headers' => [
                    'x-header-0' => str_repeat('a', 2000) . "\r\nX-Injected: 1",
                    'X-Multi' => ['first', 'second'],
                ],
            ],
        )->verify($expected);

        self::assertCount(64, $result['headers']);
        self::assertArrayHasKey('X-Multi', $result['headers']);
        self::assertArrayHasKey('X-Header-62', $result['headers']);
        self::assertArrayNotHasKey('X-Header-63', $result['headers']);

        $observed = $result['headers']['X-Header-0']['observed'];
        self::assertLessThanOrEqual(512, strlen($observed));
        self::assertStringNotContainsString("\n", $observed);
        self::assertStringNotContainsString("\r", $observed);

        self::assertSame('first, second', $result['headers']['X-Multi']['observed']);
        self::assertSame('first, second', $result['headers']['X-Multi']['expected']);
        self::assertSame('matches', $result['headers']['X-Multi']['state']);
    }

    private function verifier(callable $httpGet): HeaderResponseVerifier
    {
        return new HeaderResponseVerifier(
            $httpGet,
            static fn (): string => 'https://example.test/',
            static fn (): int => 1_700_000_000,
            static fn (): string => '9.9.9',
        );
    }
}
