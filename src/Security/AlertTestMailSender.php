<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Shared delivery path for the "Send test email" button of the four alert
 * tools. One call composes one plain-text test message and makes one mail
 * attempt through the caller's seam; it never stores state.
 *
 * Acceptance by the mail transport is not proof of delivery, and the message
 * says so instead of claiming the alert path works end to end.
 */
final class AlertTestMailSender
{
    public const ACCEPTED = 'accepted';
    public const NOT_ACCEPTED = 'not_accepted';
    public const ERROR = 'error';

    /** @var Closure(mixed, string, string): mixed */
    private Closure $mail;

    /** @var Closure(): int */
    private Closure $clock;

    /** @var Closure(): string */
    private Closure $siteName;

    public function __construct(?callable $mail = null, ?callable $clock = null, ?callable $siteName = null)
    {
        $this->mail = Closure::fromCallable($mail ?? static fn (mixed $to, string $subject, string $message): bool => (bool) \wp_mail($to, $subject, $message));
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \time());
        $this->siteName = Closure::fromCallable($siteName ?? static fn (): string => (string) \wp_specialchars_decode((string) \get_bloginfo('name'), ENT_QUOTES));
    }

    /**
     * @param mixed $recipients the recipient shape of the caller's mail seam
     * @return string accepted|not_accepted|error
     */
    public function send(mixed $recipients, string $tool): string
    {
        $site = $this->cleanSiteName(($this->siteName)());
        $date = \gmdate('Y-m-d H:i:s T', ($this->clock)());
        $subject = \sprintf(__('[%1$s] Test email: %2$s', 'cerrojo-security-toolkit'), $site, $tool);
        $message = \implode("\n", [
            \sprintf(__('Tool: %s', 'cerrojo-security-toolkit'), $tool),
            \sprintf(__('Site: %s', 'cerrojo-security-toolkit'), $site),
            \sprintf(__('Date: %s', 'cerrojo-security-toolkit'), $date),
            '',
            __("This is a test message sent from the plugin's tools page. Acceptance by the mail transport does not prove delivery.", 'cerrojo-security-toolkit'),
        ]);

        try {
            $outcome = ($this->mail)($recipients, $subject, $message);
        } catch (Throwable) {
            return self::ERROR;
        }

        return $outcome === true ? self::ACCEPTED : self::NOT_ACCEPTED;
    }

    private function cleanSiteName(mixed $value): string
    {
        if (! \is_string($value)) {
            return __('Unnamed site', 'cerrojo-security-toolkit');
        }

        $value = \trim((string) \preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $value));

        return $value === '' ? __('Unnamed site', 'cerrojo-security-toolkit') : \substr($value, 0, 200);
    }
}
