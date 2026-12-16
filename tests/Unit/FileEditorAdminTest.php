<?php

declare(strict_types=1);

namespace {
    if (! function_exists('__')) {
        function __(string $text, string $domain = 'default'): string { return $text; }
    }
    if (! function_exists('esc_html')) {
        function esc_html(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_html__')) {
        function esc_html__(string $value, string $domain): string { return esc_html($value); }
    }
    if (! function_exists('esc_attr')) {
        function esc_attr(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_url')) {
        function esc_url(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('wp_nonce_field')) {
        function wp_nonce_field(string $action): void { echo '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">'; }
    }
    if (! function_exists('submit_button')) {
        function submit_button(string $label, string $type = 'primary'): void { echo '<button type="submit" class="button button-' . esc_attr($type) . '">' . esc_html($label) . '</button>'; }
    }
    if (! function_exists('wp_unslash')) {
        function wp_unslash(string $value): string { return stripslashes($value); }
    }
    if (! function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $value): string { return trim(strip_tags($value)); }
    }
}

namespace BastionSecurityWP\Tests\Unit {

use BastionSecurityWP\Admin\FileEditorAdmin;
use BastionSecurityWP\Security\FileEditorPolicy;
use PHPUnit\Framework\TestCase;

final class FileEditorAdminTest extends TestCase
{
    public function testAuthorizedValidEnableAndDisableCommandsAreApplied(): void
    {
        $stored = false;
        $redirects = [];
        $admin = $this->admin($stored, false, true, true, $redirects);

        $admin->handle(['command' => 'enable', '_wpnonce' => 'valid']);
        self::assertTrue($stored);
        self::assertStringContainsString('bastion_notice=updated', $redirects[0]);

        $admin->handle(['command' => 'disable', '_wpnonce' => 'valid']);
        self::assertFalse($stored);
        self::assertStringContainsString('bastion_notice=updated', $redirects[1]);
    }

    public function testRedirectPreservesHardeningTabAndFragment(): void
    {
        $stored = false;
        $redirects = [];
        $this->admin($stored, false, true, true, $redirects)->handle([
            'command' => 'enable',
            '_wpnonce' => 'valid',
        ]);

        self::assertSame(
            'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=hardening&bastion_notice=updated#bastion-file-editor',
            $redirects[0],
        );
    }

    public function testUnauthorizedRequestPerformsNoMutation(): void
    {
        $stored = false;
        $redirects = [];
        $admin = $this->admin($stored, false, false, true, $redirects);

        $admin->handle(['command' => 'enable', '_wpnonce' => 'valid']);

        self::assertFalse($stored);
        self::assertStringContainsString('bastion_notice=forbidden', $redirects[0]);
    }

    public function testInvalidNonceOrCommandPerformsNoMutation(): void
    {
        $stored = false;
        $redirects = [];
        $admin = $this->admin($stored, false, true, false, $redirects);
        $admin->handle(['command' => 'enable', '_wpnonce' => 'invalid']);

        $admin = $this->admin($stored, false, true, true, $redirects);
        $admin->handle(['command' => 'toggle', '_wpnonce' => 'valid']);
        $admin->handle(['command' => ['enable'], '_wpnonce' => 'valid']);

        self::assertFalse($stored);
        self::assertStringContainsString('bastion_notice=invalid_nonce', $redirects[0]);
        self::assertStringContainsString('bastion_notice=invalid_command', $redirects[1]);
        self::assertStringContainsString('bastion_notice=invalid_command', $redirects[2]);
    }

    public function testRequestBoundaryNormalizesStringNoncesAndRejectsMalformedNonceTypesWithoutMutation(): void
    {
        $stored = false;
        $redirects = [];
        $_POST = ['command' => 'enable', '_wpnonce' => 'valid\\<ignored>'];
        $this->admin($stored, false, true, true, $redirects)->handleRequest();
        self::assertTrue($stored);

        $stored = false;
        $redirects = [];
        $_POST = ['command' => 'enable', '_wpnonce' => ['valid']];
        $this->admin($stored, false, true, true, $redirects)->handleRequest();
        self::assertFalse($stored);
        self::assertStringContainsString('bastion_notice=invalid_nonce', $redirects[0]);
        unset($_POST);
    }

    public function testNoticesUseAccurateNativeSeverities(): void
    {
        $stored = false;
        $redirects = [];
        $admin = $this->admin($stored, false, true, true, $redirects);

        foreach ([
            'updated' => 'success',
            'unchanged' => 'info',
            'external_conflict' => 'warning',
            'invalid_nonce' => 'error',
            'write_failed' => 'error',
        ] as $notice => $severity) {
            ob_start();
            $admin->renderToolSection($notice);
            $html = (string) ob_get_clean();
            self::assertStringContainsString('notice notice-' . $severity, $html, $notice);
        }
    }

    public function testPanelRendersAsOneCardWithIconChipStatusPillAndFormCard(): void
    {
        $stored = false;
        $redirects = [];
        $html = $this->render($this->admin($stored, false, true, true, $redirects));

        self::assertStringContainsString('<section id="bastion-file-editor" class="bastion-tools">', $html);
        self::assertStringContainsString('<div class="bastion-card bastion-card--tool">', $html);
        self::assertStringContainsString('<div class="bastion-card-header">', $html);
        self::assertStringContainsString('<span class="bastion-icon-chip"', $html);
        self::assertStringContainsString('<h2>WordPress file editor lock</h2>', $html);
        self::assertStringContainsString('class="bastion-pill bastion-pill--neutral">Disabled</span>', $html);
        self::assertStringNotContainsString('Status:', $html, 'The lock state is stated once, in the header pill.');
        self::assertStringContainsString('<p class="bastion-card-subtitle">', $html);
        self::assertStringContainsString('class="bastion-card bastion-form-card"', $html);
        self::assertStringContainsString('class="bastion-form-row"', $html);
        self::assertStringContainsString('name="command" value="enable"', $html);
        self::assertStringContainsString('>Enable Cerrojo lock</button>', $html);

        $multisite = $this->render($this->admin($stored, true, true, true, $redirects));
        self::assertStringContainsString('<div class="bastion-card-header">', $multisite);
        self::assertStringContainsString('class="bastion-pill bastion-pill--neutral">Disabled</span>', $multisite);
        self::assertStringContainsString('name="command" value="enable"', $multisite);
        self::assertStringContainsString('>Enable Cerrojo lock</button>', $multisite);
        self::assertStringContainsString('The runtime DISALLOW_FILE_EDIT definition applies to requests of the site where the Cerrojo preference is enabled; unless wp-config.php defines it externally, the definition disappears when the plugin is disabled or deleted.', $multisite);
        self::assertStringContainsString('On a network each site stores its own preference, so enabling it on another site changes nothing on this one.', $multisite);
        self::assertStringContainsString('No configuration file is edited.', $multisite);
        self::assertStringNotContainsString('global to the whole installation', $multisite);
        self::assertStringNotContainsString('unavailable on multisite', $multisite);
    }

    public function testMultisiteEnableRequestPersistsOptionLikeSingleSite(): void
    {
        $stored = false;
        $redirects = [];
        $admin = $this->admin($stored, true, true, true, $redirects);

        $admin->handle(['command' => 'enable', '_wpnonce' => 'valid']);

        self::assertTrue($stored);
        self::assertStringContainsString('bastion_notice=updated', $redirects[0]);
    }

    public function testUnreachableUnavailableNoticeIsNotMapped(): void
    {
        $stored = false;
        $redirects = [];
        $html = $this->render($this->admin($stored, true, true, true, $redirects), 'unavailable');

        self::assertStringNotContainsString('unavailable on multisite', $html);
        self::assertStringNotContainsString('bastion-notice', $html);
    }

    public function testExternalConstantPreventsEnablingBastionPreference(): void
    {
        $stored = false;
        $redirects = [];
        $admin = $this->admin($stored, false, true, true, $redirects, true, false);

        $admin->handle(['command' => 'enable', '_wpnonce' => 'valid']);

        self::assertFalse($stored);
        self::assertStringContainsString('bastion_notice=external_conflict', $redirects[0]);
    }

    private function render(FileEditorAdmin $admin, string $notice = ''): string
    {
        ob_start();
        $admin->renderToolSection($notice);

        return (string) ob_get_clean();
    }

    /** @param list<string> $redirects */
    private function admin(
        bool &$stored,
        bool $multisite,
        bool $authorized,
        bool $nonceValid,
        array &$redirects,
        bool $externalDefined = false,
        ?bool $externalValue = null,
    ): FileEditorAdmin
    {
        $policy = new FileEditorPolicy(
            static function () use (&$stored): bool {
                return $stored;
            },
            static function (bool $enabled) use (&$stored): bool {
                $stored = $enabled;

                return true;
            },
            static fn (): bool => $multisite,
            static fn (): array => ['defined' => $externalDefined, 'value' => $externalValue],
            static fn (): bool => true,
        );

        return new FileEditorAdmin(
            $policy,
            static fn (string $capability): bool => $authorized && $capability === 'manage_options',
            static fn (string $nonce, string $action): bool => $nonceValid && $nonce === 'valid' && $action === FileEditorAdmin::NONCE_ACTION,
            static function (string $url) use (&$redirects): bool {
                $redirects[] = $url;

                return true;
            },
            static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
            static function (): void {},
        );
    }
}
}
