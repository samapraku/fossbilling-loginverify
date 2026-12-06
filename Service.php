<?php

declare(strict_types=1);

/**
 * SPDX-License-Identifier: Apache-2.0.
 *
 * @license http://www.apache.org/licenses/LICENSE-2.0 Apache-2.0
 */

namespace Box\Mod\Loginverify;

use Box\Mod\Client\Entity\Client;
use Box\Mod\Client\Event\AfterClientLoginEvent;
use Box\Mod\Client\Event\AfterClientPasswordResetEvent;
use Box\Mod\Profile\Event\AfterClientProfilePasswordChangeEvent;
use Box\Mod\Profile\Event\BeforeClientProfileUpdateEvent;
use Box\Mod\Widgets\ProviderInterface;
use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\Schema\Column;
use Doctrine\DBAL\Schema\Index;
use Doctrine\DBAL\Schema\Index\IndexType;
use Doctrine\DBAL\Schema\PrimaryKeyConstraint;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Types;
use FOSSBilling\Core\Container\InjectionAwareInterface;
use FOSSBilling\Core\Exception\BaseException;
use FOSSBilling\Core\Exception\InformationException;
use FOSSBilling\Core\Http\CookieNames;
use FOSSBilling\Core\System\Config;
use FOSSBilling\Core\Validation\EmailValidator;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

// FOSSBilling 0.8.9 and older ignore the manifest's "requires" and install
// the module anyway. The class below would then fail on interfaces those
// versions lack, with a fatal error and no explanation. FOSSBilling loads this
// file first when installing a module, so stop here with a message instead.
if (!interface_exists(InjectionAwareInterface::class)) {
    // A plain exception: FOSSBilling's own exception classes moved between
    // releases. The admin API shows its message to staff as written.
    throw new \RuntimeException('Login verification needs a FOSSBilling release newer than 0.8.9. Update FOSSBilling, then install the module again.');
}

/**
 * Emails a one-time code when a client signs in from a browser that has not
 * been verified before, and guards the account's email address with a code
 * sent to the new address.
 *
 * A correct password alone no longer opens the client area from a new device,
 * which stops credential-stuffing bots that hold valid email/password pairs
 * but not access to the victim's inbox.
 */
class Service implements InjectionAwareInterface, ProviderInterface
{
    public const MODE_OFF = 'off';
    public const MODE_MONITOR = 'monitor';
    public const MODE_ENFORCE = 'enforce';

    /** API error code the login widget checks for to switch to the code step. */
    public const ERROR_CODE_REQUIRED = 2601;
    public const ERROR_CODE_RATE_LIMITED = 2602;

    public const PURPOSE_LOGIN = 'login';
    public const PURPOSE_EMAIL_CHANGE = 'email_change';
    public const PURPOSE_BACKUP_EMAIL = 'backup_email';

    public const SESSION_PENDING = 'loginverify_pending';
    public const COOKIE_PREFIX = 'fb_trusted_device_';

    public const CODE_TTL_SECONDS = 600;
    public const MAX_ATTEMPTS = 5;
    public const RESEND_COOLDOWN_SECONDS = 60;
    public const MAX_SENDS_PER_CHALLENGE = 3;
    /** Caps code emails per account so a bot cannot flood a victim's inbox. */
    public const MAX_LOGIN_CODES_PER_HOUR = 5;
    public const MAX_EMAIL_CHANGES_PER_HOUR = 3;
    public const UNDO_TTL_DAYS = 7;

    /** Runs before other listeners, so a held sign-in is not recorded as a login. */
    public const LISTENER_PRIORITY = 1000;

    private const SESSION_ATTRIBUTES_PREFIX = '_sf2_attributes|';

    /** @var array<string, true> tables known to exist in this process */
    private static array $knownTables = [];

    /** Set while this module finishes a sign-in, so its own login event is let through. */
    private static bool $completingLogin = false;

    protected ?\Pimple\Container $di = null;

    public function setDi(\Pimple\Container $di): void
    {
        $this->di = $di;
    }

    public function getDi(): ?\Pimple\Container
    {
        return $this->di;
    }

    /**
     * @return array<string, mixed>
     */
    public function getModulePermissions(): array
    {
        return [
            'view' => [
                'type' => 'bool',
                'display_name' => __trans('View login verification'),
                'description' => __trans('Allows the staff member to view sign-in code activity and remembered browsers.'),
            ],
            'manage' => [
                'type' => 'bool',
                'display_name' => __trans('Manage login verification'),
                'description' => __trans('Allows the staff member to let a client sign in without a code, forget remembered browsers and sign all clients out.'),
            ],
            'manage_settings' => [],
        ];
    }

    /**
     * @return array<int, array{slot: string, template: string, priority?: int}>
     */
    public function getWidgets(): array
    {
        return [
            ['slot' => 'client.page.login.form.after', 'template' => 'mod_loginverify_login'],
            ['slot' => 'client.index.dashboard.client.after', 'template' => 'mod_loginverify_dashboard'],
        ];
    }

    public function install(): bool
    {
        $this->ensureSchema();

        return true;
    }

    public function uninstall(): bool
    {
        // Tables are kept so that re-activating the module does not sign every
        // client's remembered browsers out.
        return true;
    }

    /**
     * @param array<string, mixed> $manifest
     */
    public function update(array $manifest): bool
    {
        $this->ensureSchema();

        return true;
    }

    /*
     * EVENTS
     */

    /**
     * FOSSBilling dispatches this after the password was accepted and before
     * the session is marked as signed in, so throwing here holds the sign-in.
     */
    #[AsEventListener(priority: self::LISTENER_PRIORITY)]
    public function onAfterClientLogin(AfterClientLoginEvent $event): void
    {
        if (self::$completingLogin) {
            return;
        }

        $this->checkLogin($event->clientId, (string) ($event->ip ?? ''));
    }

    #[AsEventListener]
    public function onBeforeClientProfileUpdate(BeforeClientProfileUpdateEvent $event): void
    {
        if ($this->getConfig()['mode'] === self::MODE_OFF) {
            return;
        }

        $email = trim((string) ($event->data['email'] ?? ''));
        if ($email === '') {
            return;
        }

        $client = $this->getClient($event->clientId);
        if (strcasecmp($email, (string) $client->getEmail()) !== 0) {
            throw new InformationException('To change your email address, use the Sign-in security page. We will send a confirmation code to the new address.');
        }
    }

    #[AsEventListener]
    public function onAfterClientProfilePasswordChange(AfterClientProfilePasswordChangeEvent $event): void
    {
        $this->revokeDevices($event->clientId);
    }

    #[AsEventListener]
    public function onAfterClientPasswordReset(AfterClientPasswordResetEvent $event): void
    {
        $this->revokeDevices($event->clientId);
    }

    /*
     * CONFIGURATION
     */

    /**
     * from_email and from_name are empty when the module's emails go out
     * with the sender from the email settings.
     *
     * @return array{mode: string, trust_days: int, known_before: string, from_email: string, from_name: string}
     */
    public function getConfig(): array
    {
        $config = $this->di['mod_config']('loginverify');

        $mode = $config['mode'] ?? self::MODE_OFF;
        if (!in_array($mode, [self::MODE_OFF, self::MODE_MONITOR, self::MODE_ENFORCE], true)) {
            $mode = self::MODE_OFF;
        }

        $knownBefore = (string) ($config['known_before'] ?? '2024-01-01');
        if (\DateTime::createFromFormat('Y-m-d', $knownBefore) === false) {
            $knownBefore = '2024-01-01';
        }

        $fromEmail = trim((string) ($config['from_email'] ?? ''));
        if ($fromEmail !== '' && filter_var($fromEmail, FILTER_VALIDATE_EMAIL) === false) {
            $fromEmail = '';
        }

        return [
            'mode' => $mode,
            'trust_days' => max(1, min(365, (int) ($config['trust_days'] ?? 30))),
            'known_before' => $knownBefore,
            'from_email' => $fromEmail,
            'from_name' => trim((string) ($config['from_name'] ?? '')),
        ];
    }

    /**
     * The sender of the module's emails: the one set in its settings, or the
     * email settings' sender, or the company's address and name.
     *
     * @return array{email: string, name: string}
     */
    private function sender(): array
    {
        $config = $this->getConfig();
        $settings = $this->di['mod']('email')->getConfig();
        $system = $this->di['mod_service']('system');

        return [
            'email' => $config['from_email'] ?: (($settings['from_email'] ?? '') ?: (string) $system->getParamValue('company_email')),
            'name' => $config['from_name'] ?: (($settings['from_name'] ?? '') ?: (string) $system->getParamValue('company_name')),
        ];
    }

    /*
     * SIGN-IN
     */

    /**
     * Returns to let the sign-in finish, or throws to hold it until the
     * emailed code is entered.
     */
    public function checkLogin(int $clientId, string $ip): void
    {
        $config = $this->getConfig();
        if ($config['mode'] === self::MODE_OFF) {
            return;
        }

        $this->ensureSchema();
        $country = $this->countryOf($ip);

        $device = $this->findTrustedDevice($clientId);
        if ($device !== null) {
            // Each sign-in renews the trust, so a browser in regular use is
            // not asked for a code again; only one left unused expires. The
            // country is not compared: satellite and VPN addresses change
            // country between sign-ins, and the cookie cannot be guessed.
            $days = $config['trust_days'];
            $this->db()->executeStatement(
                'UPDATE loginverify_device SET last_used_at = :now, last_ip = :ip, expires_at = :expires WHERE id = :id',
                ['now' => $this->now(), 'ip' => $ip, 'expires' => $this->now($days * 86400), 'id' => $device['id']]
            );
            $this->setTrustCookie($clientId, (string) $_COOKIE[self::COOKIE_PREFIX . $clientId], $days);
            $this->logEvent($clientId, 'trusted_device', $ip, $country);

            return;
        }

        if ($this->consumeBypass($clientId)) {
            $this->trustDevice($clientId, $ip, $country, 'bypass');
            $this->logEvent($clientId, 'bypass_used', $ip, $country);
            $this->di['logger']->info('Login verification bypass used for client #{client_id}', ['client_id' => $clientId]);

            return;
        }

        if ($config['mode'] === self::MODE_MONITOR) {
            if ($this->isKnownCountry($clientId, $country, $config['known_before'])) {
                $this->trustDevice($clientId, $ip, $country, 'known_country');
                $this->logEvent($clientId, 'monitor_trusted', $ip, $country);
            } else {
                $this->logEvent($clientId, 'monitor_would_challenge', $ip, $country);
            }

            return;
        }

        $this->startLoginChallenge($clientId, $ip, $country);
    }

    /**
     * Returns the state of the pending sign-in for the code form.
     *
     * @return array<string, mixed>
     */
    public function getPendingLogin(): array
    {
        $pending = $this->di['session']->get(self::SESSION_PENDING);
        if (!is_array($pending)) {
            return ['pending' => false];
        }

        $challenge = $this->loadChallenge((int) $pending['challenge_id'], (int) $pending['client_id'], self::PURPOSE_LOGIN);
        if ($challenge === null || !$this->isChallengeUsable($challenge)) {
            $this->di['session']->delete(self::SESSION_PENDING);

            return ['pending' => false];
        }

        return [
            'pending' => true,
            'email' => $this->maskedCodeRecipients((int) $pending['client_id']),
            'expires_in' => max(0, strtotime((string) $challenge['expires_at']) - time()),
            'resend_in' => $this->resendWait($challenge),
            'resend_cooldown' => self::RESEND_COOLDOWN_SECONDS,
            'sends_left' => max(0, self::MAX_SENDS_PER_CHALLENGE - (int) $challenge['sends']),
        ];
    }

    /**
     * Checks the emailed code and finishes the sign-in that is waiting for it.
     *
     * @return array<string, mixed> - session data, as from client/login
     */
    public function verifyLoginCode(string $code, bool $remember, string $ip): array
    {
        $pending = $this->di['session']->get(self::SESSION_PENDING);
        if (!is_array($pending)) {
            throw new InformationException('Your sign-in has expired. Please sign in again.');
        }

        $clientId = (int) $pending['client_id'];
        $challenge = $this->loadChallenge((int) $pending['challenge_id'], $clientId, self::PURPOSE_LOGIN);
        if ($challenge === null || !$this->isChallengeUsable($challenge)) {
            $this->di['session']->delete(self::SESSION_PENDING);

            throw new InformationException('Your sign-in code has expired. Please sign in again.');
        }

        $country = $this->countryOf($ip);
        if (!$this->checkCode($challenge, $code)) {
            $this->logEvent($clientId, 'code_failed', $ip, $country);
            $left = self::MAX_ATTEMPTS - ((int) $challenge['attempts'] + 1);
            if ($left <= 0) {
                $this->di['session']->delete(self::SESSION_PENDING);

                throw new InformationException('Too many incorrect codes. Please sign in again.');
            }

            throw new InformationException('That code is not correct. Attempts left: :left.', [':left' => $left]);
        }

        $this->di['session']->delete(self::SESSION_PENDING);

        $client = $this->getClient($clientId);
        if ($client->getStatus() !== Client::ACTIVE) {
            throw new InformationException('Please check your login details.', [], 401);
        }

        if ($remember) {
            $this->trustDevice($clientId, $ip, $country, 'code');
        }
        $this->logEvent($clientId, 'code_verified', $ip, $country);

        return $this->completeLogin($client, $ip);
    }

    public function resendLoginCode(string $ip): bool
    {
        $pending = $this->di['session']->get(self::SESSION_PENDING);
        if (!is_array($pending)) {
            throw new InformationException('Your sign-in has expired. Please sign in again.');
        }

        $clientId = (int) $pending['client_id'];
        $challenge = $this->loadChallenge((int) $pending['challenge_id'], $clientId, self::PURPOSE_LOGIN);
        if ($challenge === null || !$this->isChallengeUsable($challenge)) {
            $this->di['session']->delete(self::SESSION_PENDING);

            throw new InformationException('Your sign-in code has expired. Please sign in again.');
        }

        $wait = $this->resendWait($challenge);
        if ($wait > 0) {
            throw new InformationException('Please wait :seconds seconds before requesting another code.', [':seconds' => $wait]);
        }
        if ((int) $challenge['sends'] >= self::MAX_SENDS_PER_CHALLENGE) {
            throw new InformationException('No more codes can be sent for this sign-in. Please sign in again.');
        }

        $code = $this->generateCode();
        $this->db()->executeStatement(
            'UPDATE loginverify_challenge
                SET code_hash = :hash, sends = sends + 1, last_sent_at = :now, expires_at = :expires, updated_at = :now
              WHERE id = :id',
            [
                'hash' => $this->hashCode((int) $challenge['id'], $code),
                'now' => $this->now(),
                'expires' => $this->now(self::CODE_TTL_SECONDS),
                'id' => $challenge['id'],
            ]
        );
        $country = $this->countryOf($ip);
        $this->sendLoginCode($clientId, $code, $ip, $country);
        $this->logEvent($clientId, 'code_resent', $ip, $country);

        return true;
    }

    public function cancelPendingLogin(): bool
    {
        $this->di['session']->delete(self::SESSION_PENDING);

        return true;
    }

    /**
     * Marks the session as signed in, the way client/login does once no
     * listener holds the sign-in, and records the login for other modules.
     *
     * @return array<string, mixed>
     */
    private function completeLogin(Client $client, string $ip): array
    {
        self::$completingLogin = true;

        try {
            $this->di['event_dispatcher']->dispatch(new AfterClientLoginEvent((int) $client->getId(), $ip));
        } finally {
            self::$completingLogin = false;
        }

        $session = $this->di['session'];
        $oldSession = $session->getId();
        $session->regenerateId();
        $result = $this->di['mod_service']('client')->toSessionArray($client);
        $session->set('client_id', $client->getId());

        $this->di['logger']->info('Client #{client_id} logged in', ['client_id' => $client->getId()]);
        $session->delete('redirect_uri');

        if (!empty($client->getLang())) {
            $this->di['cookie_queue']->queue(CookieNames::LOCALE, $client->getLang(), strtotime('+1 month'), '/');
        }

        $this->di['mod_service']('cart')->transferFromOtherSession((string) $oldSession);

        return $result;
    }

    /*
     * EMAIL CHANGE
     */

    public function requestEmailChange(Client $client, string $newEmail, string $password, string $ip): bool
    {
        $this->ensureSchema();

        $newEmail = (string) EmailValidator::validateAndSanitizeEmail($newEmail);
        if (strcasecmp($newEmail, (string) $client->getEmail()) === 0) {
            throw new InformationException('This is already your email address.');
        }
        if (!$this->di['password']->verify($password, (string) $client->getPass())) {
            throw new InformationException('Current password incorrect');
        }
        if ($this->di['mod_service']('client')->emailAlreadyRegistered($newEmail, $client)) {
            throw new InformationException('Can not change email. It is already registered.');
        }

        $recent = (int) $this->db()->fetchOne(
            'SELECT COUNT(*) FROM loginverify_challenge WHERE client_id = :c AND purpose = :p AND created_at > :since',
            ['c' => $client->getId(), 'p' => self::PURPOSE_EMAIL_CHANGE, 'since' => $this->now(-3600)]
        );
        if ($recent >= self::MAX_EMAIL_CHANGES_PER_HOUR) {
            throw new InformationException('Too many email change requests. Please try again in an hour.');
        }

        // Only the newest request counts.
        $this->db()->executeStatement(
            'UPDATE loginverify_challenge SET consumed_at = :now WHERE client_id = :c AND purpose = :p AND consumed_at IS NULL',
            ['now' => $this->now(), 'c' => $client->getId(), 'p' => self::PURPOSE_EMAIL_CHANGE]
        );

        $code = $this->generateCode();
        $country = $this->countryOf($ip);
        $this->createChallenge((int) $client->getId(), self::PURPOSE_EMAIL_CHANGE, $code, $ip, $country, $newEmail);

        $this->sendSecretEmail('mod_loginverify_email_change_code', $client, $newEmail, [
            'verification_code' => $code,
            'minutes' => intdiv(self::CODE_TTL_SECONDS, 60),
        ]);
        $this->logEvent((int) $client->getId(), 'email_change_requested', $ip, $country);

        return true;
    }

    public function confirmEmailChange(Client $client, string $code, string $ip): bool
    {
        $this->ensureSchema();

        $challenge = $this->fetchRow(
            'SELECT * FROM loginverify_challenge
              WHERE client_id = :c AND purpose = :p AND consumed_at IS NULL
              ORDER BY id DESC LIMIT 1',
            ['c' => $client->getId(), 'p' => self::PURPOSE_EMAIL_CHANGE]
        );
        if ($challenge === [] || !$this->isChallengeUsable($challenge)) {
            throw new InformationException('Your code has expired. Please request a new one.');
        }
        if (!$this->checkCode($challenge, $code)) {
            $left = self::MAX_ATTEMPTS - ((int) $challenge['attempts'] + 1);
            if ($left <= 0) {
                throw new InformationException('Too many incorrect codes. Please request a new one.');
            }

            throw new InformationException('That code is not correct. Attempts left: :left.', [':left' => $left]);
        }

        $newEmail = (string) $challenge['target_email'];
        if ($this->di['mod_service']('client')->emailAlreadyRegistered($newEmail, $client)) {
            throw new InformationException('Can not change email. It is already registered.');
        }

        $oldEmail = (string) $client->getEmail();
        // The code that just arrived proves the new address works.
        $client->setEmail($newEmail)->setEmailApproved(true)->setUpdatedAt(new \DateTimeImmutable());
        $this->di['em']->flush();

        $undoToken = bin2hex(random_bytes(32));
        $this->db()->executeStatement(
            'INSERT INTO loginverify_email_change (client_id, old_email, new_email, undo_hash, undo_expires_at, ip, created_at, updated_at)
             VALUES (:c, :old, :new, :hash, :expires, :ip, :now, :now)',
            [
                'c' => $client->getId(),
                'old' => $oldEmail,
                'new' => $newEmail,
                'hash' => hash('sha256', $undoToken),
                'expires' => $this->now(self::UNDO_TTL_DAYS * 86400),
                'ip' => $ip,
                'now' => $this->now(),
            ]
        );

        $this->sendSecretEmail('mod_loginverify_email_changed', $client, $oldEmail, [
            'new_email' => $this->maskEmail($newEmail),
            'undo_url' => $this->di['url']->link('loginverify/undo/' . $undoToken),
            'undo_days' => self::UNDO_TTL_DAYS,
            'ip' => $ip,
        ]);

        $this->logEvent((int) $client->getId(), 'email_changed', $ip, $this->countryOf($ip));
        $this->di['logger']->info('Client #{client_id} changed email address after code confirmation', ['client_id' => $client->getId()]);

        return true;
    }

    /**
     * @return array<string, mixed>
     */
    public function getEmailChangeUndo(string $token): array
    {
        $row = $this->findUndo($token);

        return [
            'old_email' => $this->maskEmail((string) $row['old_email']),
            'new_email' => $this->maskEmail((string) $row['new_email']),
            'changed_at' => $row['created_at'],
        ];
    }

    /**
     * Restores the previous email address from the link mailed to it, and
     * signs every session and remembered browser of the account out.
     */
    public function undoEmailChange(string $token, string $ip): bool
    {
        $row = $this->findUndo($token);
        $client = $this->getClient((int) $row['client_id']);

        $oldEmail = (string) $row['old_email'];
        if ($this->di['mod_service']('client')->emailAlreadyRegistered($oldEmail, $client)) {
            throw new InformationException('This email address is now used by another account. Please contact support.');
        }

        // Following the link proves the old address works.
        $client->setEmail($oldEmail)->setEmailApproved(true)->setUpdatedAt(new \DateTimeImmutable());
        $this->di['em']->flush();

        $this->db()->executeStatement(
            'UPDATE loginverify_email_change SET undone_at = :now, updated_at = :now WHERE id = :id',
            ['now' => $this->now(), 'id' => $row['id']]
        );

        $this->revokeDevices((int) $client->getId());
        // Whoever changed the address may also have set a backup address to
        // keep receiving sign-in codes.
        $this->db()->executeStatement('DELETE FROM loginverify_backup_email WHERE client_id = :c', ['c' => $client->getId()]);
        $this->di['mod_service']('profile')->invalidateSessions('client', (int) $client->getId());

        $this->logEvent((int) $client->getId(), 'email_change_undone', $ip, $this->countryOf($ip));
        $this->di['logger']->info('Email change for client #{client_id} was undone from the link sent to the old address', ['client_id' => $client->getId()]);

        return true;
    }

    /*
     * BACKUP EMAIL
     */

    /**
     * The confirmed backup address of a client, or null.
     */
    public function getBackupEmail(int $clientId): ?string
    {
        $this->ensureSchema();
        $email = $this->db()->fetchOne('SELECT email FROM loginverify_backup_email WHERE client_id = :c', ['c' => $clientId]);

        return is_string($email) && $email !== '' ? $email : null;
    }

    /**
     * Whether the client's email address is at a domain the client hosts or
     * registered on this FOSSBilling installation. If that service is down or
     * suspended, sign-in codes cannot reach the client, so a backup address
     * elsewhere is required.
     */
    public function isBackupEmailRequired(Client $client): bool
    {
        $domain = $this->emailDomain((string) $client->getEmail());

        return $domain !== '' && in_array($domain, $this->clientDomains((int) $client->getId()), true);
    }

    /**
     * @return array{email: ?string, required: bool}
     */
    public function getBackupEmailStatus(Client $client): array
    {
        return [
            'email' => $this->getBackupEmail((int) $client->getId()),
            'required' => $this->isBackupEmailRequired($client),
        ];
    }

    public function requestBackupEmail(Client $client, string $backupEmail, string $password, string $ip): bool
    {
        $this->ensureSchema();

        $backupEmail = (string) EmailValidator::validateAndSanitizeEmail($backupEmail);
        if (!$this->di['password']->verify($password, (string) $client->getPass())) {
            throw new InformationException('Current password incorrect');
        }
        if (strcasecmp($backupEmail, (string) $client->getEmail()) === 0) {
            throw new InformationException('The backup email address must be different from your main address.');
        }
        if (in_array($this->emailDomain($backupEmail), $this->clientDomains((int) $client->getId()), true)) {
            throw new InformationException('The backup email address must not be at a domain hosted or registered with us, so that it still works if that service is down. Use an address with another provider.');
        }

        $recent = (int) $this->db()->fetchOne(
            'SELECT COUNT(*) FROM loginverify_challenge WHERE client_id = :c AND purpose = :p AND created_at > :since',
            ['c' => $client->getId(), 'p' => self::PURPOSE_BACKUP_EMAIL, 'since' => $this->now(-3600)]
        );
        if ($recent >= self::MAX_EMAIL_CHANGES_PER_HOUR) {
            throw new InformationException('Too many requests. Please try again in an hour.');
        }

        $this->db()->executeStatement(
            'UPDATE loginverify_challenge SET consumed_at = :now WHERE client_id = :c AND purpose = :p AND consumed_at IS NULL',
            ['now' => $this->now(), 'c' => $client->getId(), 'p' => self::PURPOSE_BACKUP_EMAIL]
        );

        $code = $this->generateCode();
        $country = $this->countryOf($ip);
        $this->createChallenge((int) $client->getId(), self::PURPOSE_BACKUP_EMAIL, $code, $ip, $country, $backupEmail);

        $this->sendSecretEmail('mod_loginverify_backup_email_code', $client, $backupEmail, [
            'verification_code' => $code,
            'minutes' => intdiv(self::CODE_TTL_SECONDS, 60),
        ]);
        $this->logEvent((int) $client->getId(), 'backup_email_requested', $ip, $country);

        return true;
    }

    public function confirmBackupEmail(Client $client, string $code, string $ip): bool
    {
        $this->ensureSchema();

        $challenge = $this->fetchRow(
            'SELECT * FROM loginverify_challenge
              WHERE client_id = :c AND purpose = :p AND consumed_at IS NULL
              ORDER BY id DESC LIMIT 1',
            ['c' => $client->getId(), 'p' => self::PURPOSE_BACKUP_EMAIL]
        );
        if ($challenge === [] || !$this->isChallengeUsable($challenge)) {
            throw new InformationException('Your code has expired. Please request a new one.');
        }
        if (!$this->checkCode($challenge, $code)) {
            $left = self::MAX_ATTEMPTS - ((int) $challenge['attempts'] + 1);
            if ($left <= 0) {
                throw new InformationException('Too many incorrect codes. Please request a new one.');
            }

            throw new InformationException('That code is not correct. Attempts left: :left.', [':left' => $left]);
        }

        $backupEmail = (string) $challenge['target_email'];
        $this->saveBackupEmail((int) $client->getId(), $backupEmail);
        $this->notifyBackupEmailChange($client, $backupEmail, true, $ip);
        $this->logEvent((int) $client->getId(), 'backup_email_set', $ip, $this->countryOf($ip));
        $this->di['logger']->info('Client #{client_id} set a backup email address for sign-in codes', ['client_id' => $client->getId()]);

        return true;
    }

    public function removeBackupEmail(Client $client, string $password, string $ip): bool
    {
        $this->ensureSchema();
        if (!$this->di['password']->verify($password, (string) $client->getPass())) {
            throw new InformationException('Current password incorrect');
        }

        $backupEmail = $this->getBackupEmail((int) $client->getId());
        if ($backupEmail === null) {
            return true;
        }
        $this->db()->executeStatement('DELETE FROM loginverify_backup_email WHERE client_id = :c', ['c' => $client->getId()]);
        $this->notifyBackupEmailChange($client, $backupEmail, false, $ip);
        $this->logEvent((int) $client->getId(), 'backup_email_removed', $ip, $this->countryOf($ip));
        $this->di['logger']->info('Client #{client_id} removed the backup email address', ['client_id' => $client->getId()]);

        return true;
    }

    /**
     * Removes a client's backup address on behalf of staff, e.g. after the
     * client lost access to it.
     */
    public function adminRemoveBackupEmail(int $clientId): bool
    {
        $this->ensureSchema();
        $this->db()->executeStatement('DELETE FROM loginverify_backup_email WHERE client_id = :c', ['c' => $clientId]);
        $this->logEvent($clientId, 'backup_email_removed_by_staff', null, null);
        $this->di['logger']->info('Removed the backup email address of client #{client_id}', ['client_id' => $clientId]);

        return true;
    }

    /**
     * Tells the main address that a backup address was set or removed, so
     * that an attacker who is signed in cannot quietly add their own.
     */
    private function notifyBackupEmailChange(Client $client, string $backupEmail, bool $added, string $ip): void
    {
        $sender = $this->sender();
        $this->di['mod_service']('email')->sendTemplate([
            'code' => 'mod_loginverify_backup_email_changed',
            'from' => $sender['email'],
            'from_name' => $sender['name'],
            'to_client' => $client->getId(),
            'backup_email' => $this->maskEmail($backupEmail),
            'added' => $added,
            'ip' => $ip,
            'send_now' => true,
        ]);
    }

    private function emailDomain(string $email): string
    {
        $at = strrpos($email, '@');

        return $at === false ? '' : strtolower(trim(substr($email, $at + 1)));
    }

    /**
     * Stores the client's verified backup address, replacing an earlier one.
     */
    private function saveBackupEmail(int $clientId, string $email): void
    {
        $params = ['c' => $clientId, 'email' => $email, 'now' => $this->now()];
        $update = 'UPDATE loginverify_backup_email SET email = :email, verified_at = :now, updated_at = :now WHERE client_id = :c';

        if ($this->db()->fetchOne('SELECT 1 FROM loginverify_backup_email WHERE client_id = :c', ['c' => $clientId])) {
            $this->db()->executeStatement($update, $params);

            return;
        }

        try {
            $this->db()->executeStatement(
                'INSERT INTO loginverify_backup_email (client_id, email, verified_at, created_at, updated_at)
                 VALUES (:c, :email, :now, :now, :now)',
                $params
            );
        } catch (UniqueConstraintViolationException) {
            // Another request stored one in the meantime.
            $this->db()->executeStatement($update, $params);
        }
    }

    /**
     * Domains of the client's hosting accounts and of the domains the client
     * registered or transferred here, in any state.
     *
     * @return list<string>
     */
    private function clientDomains(int $clientId): array
    {
        $rows = $this->db()->fetchAllAssociative(
            'SELECT sld, tld FROM service_hosting WHERE client_id = :c AND sld IS NOT NULL AND tld IS NOT NULL
             UNION
             SELECT sld, tld FROM service_domain WHERE client_id = :c AND sld IS NOT NULL AND tld IS NOT NULL',
            ['c' => $clientId]
        );

        return array_values(array_unique(array_map(
            static fn (array $row): string => strtolower($row['sld'] . $row['tld']),
            $rows
        )));
    }

    /*
     * ADMINISTRATION
     */

    public function grantBypass(int $clientId, int $hours, ?int $adminId): bool
    {
        $this->ensureSchema();
        $this->getClient($clientId);

        $hours = max(1, min(168, $hours));
        $this->db()->executeStatement(
            'INSERT INTO loginverify_bypass (client_id, admin_id, expires_at, created_at) VALUES (:c, :a, :expires, :now)',
            ['c' => $clientId, 'a' => $adminId, 'expires' => $this->now($hours * 3600), 'now' => $this->now()]
        );
        $this->logEvent($clientId, 'bypass_granted', null, null);
        $this->di['logger']->info('Granted login verification bypass for client #{client_id} for {hours} hours', ['client_id' => $clientId, 'hours' => $hours]);

        return true;
    }

    public function clientExists(int $clientId): bool
    {
        return $clientId > 0 && (bool) $this->db()->fetchOne('SELECT 1 FROM client WHERE id = :id', ['id' => $clientId]);
    }

    /**
     * The client ID for what staff typed: a client ID or the client's email.
     */
    public function findClientId(string $idOrEmail): int
    {
        $idOrEmail = trim($idOrEmail);
        if (ctype_digit($idOrEmail)) {
            $this->getClient((int) $idOrEmail);

            return (int) $idOrEmail;
        }

        $id = $this->db()->fetchOne('SELECT id FROM client WHERE email = :e', ['e' => $idOrEmail]);
        if (!$id) {
            throw new InformationException('No client has the email address :email', [':email' => $idOrEmail]);
        }

        return (int) $id;
    }

    /**
     * Bypasses granted in the last 30 days, newest first, with their state:
     * waiting (the next sign-in will not need a code), used, or ended
     * (expired or cancelled before it was used).
     *
     * @return list<array<string, mixed>>
     */
    public function getBypasses(): array
    {
        $this->ensureSchema();

        $rows = $this->db()->fetchAllAssociative(
            'SELECT b.id, b.client_id, c.email, c.first_name, c.last_name,
                    a.name AS admin_name, b.created_at, b.expires_at, b.used_at
               FROM loginverify_bypass b
               LEFT JOIN client c ON c.id = b.client_id
               LEFT JOIN admin a ON a.id = b.admin_id
              WHERE b.created_at > :since
              ORDER BY b.id DESC LIMIT 100',
            ['since' => $this->now(-30 * 86400)]
        );

        $now = $this->now();
        foreach ($rows as &$row) {
            $row['client_name'] = trim($row['first_name'] . ' ' . $row['last_name']);
            unset($row['first_name'], $row['last_name']);
            $row['status'] = match (true) {
                $row['used_at'] !== null => 'used',
                (string) $row['expires_at'] > $now => 'waiting',
                default => 'ended',
            };
        }
        unset($row);

        return $rows;
    }

    /**
     * Ends a bypass that was not used yet, e.g. one granted to the wrong client.
     */
    public function cancelBypass(int $bypassId): bool
    {
        $this->ensureSchema();

        $clientId = $this->db()->fetchOne(
            'SELECT client_id FROM loginverify_bypass WHERE id = :id AND used_at IS NULL AND expires_at > :now',
            ['id' => $bypassId, 'now' => $this->now()]
        );
        if (!$clientId) {
            throw new InformationException('The bypass was already used or has ended');
        }

        $this->db()->executeStatement(
            'UPDATE loginverify_bypass SET expires_at = :now WHERE id = :id',
            ['now' => $this->now(), 'id' => $bypassId]
        );
        $this->logEvent((int) $clientId, 'bypass_cancelled', null, null);
        $this->di['logger']->info('Cancelled login verification bypass #{bypass_id} for client #{client_id}', ['bypass_id' => $bypassId, 'client_id' => $clientId]);

        return true;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function getDevices(int $clientId): array
    {
        $this->ensureSchema();

        return $this->db()->fetchAllAssociative(
            'SELECT id, source, country, first_ip, last_ip, user_agent, created_at, last_used_at, expires_at, revoked_at
               FROM loginverify_device WHERE client_id = :c ORDER BY id DESC LIMIT 50',
            ['c' => $clientId]
        );
    }

    public function revokeDevice(int $deviceId): bool
    {
        $this->ensureSchema();
        $this->db()->executeStatement(
            'UPDATE loginverify_device SET revoked_at = :now WHERE id = :id AND revoked_at IS NULL',
            ['now' => $this->now(), 'id' => $deviceId]
        );

        return true;
    }

    public function revokeDevices(int $clientId): bool
    {
        $this->ensureSchema();
        $this->db()->executeStatement(
            'UPDATE loginverify_device SET revoked_at = :now WHERE client_id = :c AND revoked_at IS NULL',
            ['now' => $this->now(), 'c' => $clientId]
        );

        return true;
    }

    /**
     * @return list<array{event: mixed, last_24h: int, last_7d: int, clients_7d: int}>
     */
    public function getStats(): array
    {
        $this->ensureSchema();

        $rows = $this->db()->fetchAllAssociative(
            'SELECT event,
                    SUM(CASE WHEN created_at > :day THEN 1 ELSE 0 END) AS last_24h,
                    COUNT(*) AS last_7d,
                    COUNT(DISTINCT client_id) AS clients_7d
               FROM loginverify_event WHERE created_at > :week
              GROUP BY event ORDER BY event',
            ['day' => $this->now(-86400), 'week' => $this->now(-7 * 86400)]
        );

        return array_map(fn (array $r): array => [
            'event' => $r['event'],
            'last_24h' => (int) $r['last_24h'],
            'last_7d' => (int) $r['last_7d'],
            'clients_7d' => (int) $r['clients_7d'],
        ], $rows);
    }

    /**
     * How many clients one page of the "codes sent but never entered" list shows.
     */
    public const UNVERIFIED_PER_PAGE = 20;

    /**
     * One page of the "codes sent but never entered" list, newest first, with
     * the paging details the settings page needs. $search narrows it to
     * clients whose ID, email address or name matches.
     *
     * @return array{list: list<array<string, mixed>>, total: int, page: int, pages: int, per_page: int, search: string}
     */
    public function getUnverifiedPage(int $page = 1, string $search = '', int $perPage = self::UNVERIFIED_PER_PAGE): array
    {
        $search = trim($search);
        $perPage = max(1, min(100, $perPage));
        $total = $this->countUnverifiedClients($search);
        $pages = max(1, (int) ceil($total / $perPage));
        $page = max(1, min($page, $pages));

        return [
            'list' => $this->getUnverifiedChallenges($page, $search, $perPage),
            'total' => $total,
            'page' => $page,
            'pages' => $pages,
            'per_page' => $perPage,
            'search' => $search,
        ];
    }

    /**
     * Sign-in codes from the last week that were never entered: they expired
     * or were guessed wrong five times. Whoever triggered them had the right
     * password, so unless the client explains them, the password is stolen
     * and should be reset.
     *
     * A code followed by a successful sign-in from the same IP address is
     * left out: that was the client trying again. Each client's row says
     * whether any code came from outside the client's own country.
     *
     * @return list<array<string, mixed>>
     */
    public function getUnverifiedChallenges(int $page = 1, string $search = '', int $perPage = self::UNVERIFIED_PER_PAGE): array
    {
        $this->ensureSchema();
        [$where, $params] = $this->unverifiedFilter($search);
        $perPage = max(1, min(100, $perPage));
        $offset = (max(1, $page) - 1) * $perPage;

        $rows = $this->db()->fetchAllAssociative(
            "SELECT ch.client_id, c.email, c.country AS client_country, COUNT(*) AS codes_sent, MAX(ch.created_at) AS last_sent
               FROM loginverify_challenge ch
               JOIN client c ON c.id = ch.client_id
              WHERE {$where}
              GROUP BY ch.client_id, c.email, c.country
              ORDER BY last_sent DESC, ch.client_id DESC
              LIMIT {$perPage} OFFSET {$offset}",
            $params
        );
        if ($rows === []) {
            return [];
        }

        // Gathered here rather than with GROUP_CONCAT, which PostgreSQL lacks.
        $countries = [];
        foreach ($this->db()->fetchAllAssociative(
            "SELECT DISTINCT ch.client_id, ch.country FROM loginverify_challenge ch JOIN client c ON c.id = ch.client_id
              WHERE {$where} AND ch.country IS NOT NULL AND ch.client_id IN (:page_clients)",
            $params + ['page_clients' => array_map(static fn (array $row): int => (int) $row['client_id'], $rows)],
            ['page_clients' => ArrayParameterType::INTEGER]
        ) as $row) {
            $countries[(int) $row['client_id']][] = strtoupper((string) $row['country']);
        }

        foreach ($rows as &$row) {
            $list = $countries[(int) $row['client_id']] ?? [];
            sort($list);
            $home = strtoupper(trim((string) $row['client_country']));
            $row['client_country'] = $home === '' ? null : $home;
            $row['countries'] = $list === [] ? null : implode(',', $list);
            $row['other_country'] = $home !== '' && array_diff($list, [$home]) !== [];
        }
        unset($row);

        return $rows;
    }

    /**
     * How many clients the "codes sent but never entered" list has in all.
     */
    public function countUnverifiedClients(string $search = ''): int
    {
        $this->ensureSchema();
        [$where, $params] = $this->unverifiedFilter($search);

        return (int) $this->db()->fetchOne(
            "SELECT COUNT(DISTINCT ch.client_id) FROM loginverify_challenge ch JOIN client c ON c.id = ch.client_id WHERE {$where}",
            $params
        );
    }

    /**
     * @return array{string, array<string, int|string>}
     */
    private function unverifiedFilter(string $search = ''): array
    {
        $where = "ch.purpose = :p AND ch.created_at > :week
                AND (
                    (ch.consumed_at IS NULL AND ch.expires_at <= :now)
                    OR ch.attempts >= :max
                )
                AND NOT EXISTS (
                    SELECT 1 FROM loginverify_event e
                     WHERE e.client_id = ch.client_id AND e.ip = ch.ip AND e.created_at > ch.created_at
                       AND e.event IN ('code_verified', 'bypass_used', 'trusted_device')
                )";
        $params = ['p' => self::PURPOSE_LOGIN, 'week' => $this->now(-7 * 86400), 'now' => $this->now(), 'max' => self::MAX_ATTEMPTS];

        $search = trim($search);
        if ($search !== '') {
            // "!" escapes LIKE's wildcards the same way on every database.
            $params['q'] = '%' . strtr(mb_strtolower($search), ['!' => '!!', '%' => '!%', '_' => '!_']) . '%';
            $match = "LOWER(c.email) LIKE :q ESCAPE '!' OR LOWER(c.first_name) LIKE :q ESCAPE '!' OR LOWER(c.last_name) LIKE :q ESCAPE '!'";
            if (ctype_digit($search)) {
                $params['client'] = (int) $search;
                $match = "c.id = :client OR {$match}";
            }
            $where .= " AND ({$match})";
        }

        return [$where, $params];
    }

    /**
     * Signs every client out. Used when switching to enforce mode, so that
     * sessions opened by an attacker before the switch do not survive it.
     */
    public function signOutAllClients(): int
    {
        $count = 0;
        $sessions = $this->db()->fetchAllAssociative('SELECT id, content FROM session WHERE content IS NOT NULL');
        foreach ($sessions as $session) {
            // PostgreSQL hands binary columns back as streams.
            $data = self::binaryString($session['content']);
            if ($data === '') {
                continue;
            }
            $clientId = $this->sessionAttributes($data)['client_id'] ?? null;
            if (is_int($clientId) && $clientId > 0) {
                $this->db()->executeStatement('DELETE FROM session WHERE id = :id', ['id' => self::binaryString($session['id'])]);
                ++$count;
            }
        }
        $this->di['logger']->info('Signed out {count} client sessions', ['count' => $count]);

        return $count;
    }

    private static function binaryString(mixed $value): string
    {
        return is_resource($value) ? (string) stream_get_contents($value) : (string) $value;
    }

    /**
     * The attribute bag of a stored Symfony session, as Profile does it.
     *
     * @return array<string, mixed>
     */
    private function sessionAttributes(string $data): array
    {
        if (!str_starts_with($data, self::SESSION_ATTRIBUTES_PREFIX)) {
            return [];
        }

        // PHP concatenates the serialized bags; unserialize() returns the
        // first and warns about the rest.
        set_error_handler(static fn (int $severity, string $message): bool => $severity === E_WARNING && str_starts_with($message, 'unserialize():'), E_WARNING);

        try {
            $attributes = unserialize(substr($data, strlen(self::SESSION_ATTRIBUTES_PREFIX)), ['allowed_classes' => false]);
        } finally {
            restore_error_handler();
        }

        return is_array($attributes) ? $attributes : [];
    }

    /*
     * INTERNALS
     */

    private function startLoginChallenge(int $clientId, string $ip, ?string $country): never
    {
        $sentLastHour = (int) $this->db()->fetchOne(
            'SELECT COALESCE(SUM(sends), 0) FROM loginverify_challenge WHERE client_id = :c AND purpose = :p AND created_at > :since',
            ['c' => $clientId, 'p' => self::PURPOSE_LOGIN, 'since' => $this->now(-3600)]
        );
        if ($sentLastHour >= self::MAX_LOGIN_CODES_PER_HOUR) {
            $this->logEvent($clientId, 'code_rate_limited', $ip, $country);

            throw new InformationException('Too many sign-in attempts for this account. Please try again in an hour or reset your password.', null, self::ERROR_CODE_RATE_LIMITED);
        }

        $code = $this->generateCode();
        $challengeId = $this->createChallenge($clientId, self::PURPOSE_LOGIN, $code, $ip, $country, null);
        $this->sendLoginCode($clientId, $code, $ip, $country);

        $this->di['session']->set(self::SESSION_PENDING, ['client_id' => $clientId, 'challenge_id' => $challengeId]);
        $this->logEvent($clientId, 'code_sent', $ip, $country);
        $this->di['logger']->info('Sent sign-in verification code to client #{client_id}', ['client_id' => $clientId]);

        throw new InformationException('We emailed a sign-in code to :email. Enter it on the sign-in page to finish signing in.', [':email' => $this->maskedCodeRecipients($clientId)], self::ERROR_CODE_REQUIRED);
    }

    private function sendLoginCode(int $clientId, string $code, string $ip, ?string $country): void
    {
        $vars = [
            'verification_code' => $code,
            'minutes' => intdiv(self::CODE_TTL_SECONDS, 60),
            'ip' => $ip,
            'country' => $country ?? 'unknown',
            'requested_at' => gmdate('Y-m-d H:i') . ' UTC',
        ];
        $client = $this->getClient($clientId);
        $this->sendSecretEmail('mod_loginverify_code', $client, (string) $client->getEmail(), $vars);

        // Also to the backup address, which reaches the client when the
        // primary one is down, e.g. because it is hosted on the service the
        // client needs to sign in to restore.
        $backup = $this->getBackupEmail($clientId);
        if ($backup !== null) {
            $this->sendSecretEmail('mod_loginverify_code', $client, $backup, $vars);
        }
    }

    /**
     * Sends an email that carries a code or an undo link.
     *
     * Codes and undo tokens are stored only as hashes, so a readable copy in
     * the email history, the email queue or a BCC mailbox would undo that.
     * The Email module keeps those copies of every email except its own fixed
     * list of secret templates. So the module renders its template itself
     * (staff edits to the template still apply) and hands the result to
     * sendMail() as a sensitive delivery: sent at once, never queued, logged
     * or BCC'd. If sending fails, the client asks for a new code.
     *
     * @param array<string, mixed> $vars
     */
    private function sendSecretEmail(string $code, Client $client, string $to, array $vars): void
    {
        $email = $this->di['mod_service']('email');
        $templates = $email->getTemplateRepository();
        $template = $templates->findOneByActionCode($code);
        if ($template === null) {
            // Creates the records of the installed modules' email templates.
            $email->templateBatchGenerate();
            $template = $templates->findOneByActionCode($code);
        }
        if ($template === null) {
            throw new BaseException('The :code email template is missing.', [':code' => $code]);
        }
        if (!$template->isEnabled()) {
            return;
        }

        $vars['c'] = ['first_name' => $client->getFirstName(), 'last_name' => $client->getLastName()];
        $timezone = $client->getTimezone() ?: null;
        $locale = $client->getLang() ?: null;
        $system = $this->di['mod_service']('system');
        $subject = $system->renderEmailSubjectString((string) $template->getSubject(), $vars, $timezone, $locale, protectErrors: true);
        $content = $system->renderEmailTplString((string) $template->getContent(), $vars, $timezone, $locale, protectErrors: true);

        $sender = $this->sender();

        $sent = $email->sendMail($to, $sender['email'], $subject, $content, $client->getFullName(), $sender['name'], $client->getId(), null, true, false, null, sensitiveDelivery: true);
        if (!$sent) {
            $this->di['logger']->warning('Could not send the {template} email for client #{client_id}', ['template' => $code, 'client_id' => $client->getId()]);
        }
    }

    /**
     * The addresses a sign-in code goes to, masked, for messages.
     */
    private function maskedCodeRecipients(int $clientId): string
    {
        $masked = [$this->maskEmail((string) $this->getClient($clientId)->getEmail())];
        $backup = $this->getBackupEmail($clientId);
        if ($backup !== null) {
            $masked[] = $this->maskEmail($backup);
        }

        return implode(' and ', $masked);
    }

    private function createChallenge(int $clientId, string $purpose, string $code, string $ip, ?string $country, ?string $targetEmail): int
    {
        $now = $this->now();
        $this->db()->executeStatement(
            'INSERT INTO loginverify_challenge
                (client_id, purpose, code_hash, target_email, ip, country, attempts, sends, last_sent_at, expires_at, created_at, updated_at)
             VALUES (:c, :p, :hash, :target, :ip, :country, 0, 1, :now, :expires, :now, :now)',
            [
                'c' => $clientId,
                'p' => $purpose,
                'hash' => '',
                'target' => $targetEmail,
                'ip' => $ip,
                'country' => $country,
                'now' => $now,
                'expires' => $this->now(self::CODE_TTL_SECONDS),
            ]
        );
        $id = (int) $this->db()->lastInsertId();

        // The hash is keyed on the row id, so it is written once the id exists.
        $this->db()->executeStatement(
            'UPDATE loginverify_challenge SET code_hash = :hash WHERE id = :id',
            ['hash' => $this->hashCode($id, $code), 'id' => $id]
        );

        return $id;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function loadChallenge(int $challengeId, int $clientId, string $purpose): ?array
    {
        $row = $this->fetchRow(
            'SELECT * FROM loginverify_challenge WHERE id = :id AND client_id = :c AND purpose = :p',
            ['id' => $challengeId, 'c' => $clientId, 'p' => $purpose]
        );

        return $row === [] ? null : $row;
    }

    /**
     * @param array<string, mixed> $challenge
     */
    private function isChallengeUsable(array $challenge): bool
    {
        return $challenge['consumed_at'] === null
            && (int) $challenge['attempts'] < self::MAX_ATTEMPTS
            && strtotime((string) $challenge['expires_at']) > time();
    }

    /**
     * Compares the code and records the attempt. A correct code consumes the
     * challenge; the fifth wrong one does too.
     *
     * @param array<string, mixed> $challenge
     */
    private function checkCode(array $challenge, string $code): bool
    {
        $code = preg_replace('/\D/', '', $code) ?? '';
        $ok = strlen($code) === 6 && hash_equals((string) $challenge['code_hash'], $this->hashCode((int) $challenge['id'], $code));

        $attempts = (int) $challenge['attempts'] + ($ok ? 0 : 1);
        $consumed = $ok || $attempts >= self::MAX_ATTEMPTS;
        $this->db()->executeStatement(
            'UPDATE loginverify_challenge SET attempts = :a, consumed_at = :consumed, updated_at = :now WHERE id = :id',
            ['a' => $attempts, 'consumed' => $consumed ? $this->now() : null, 'now' => $this->now(), 'id' => $challenge['id']]
        );

        return $ok;
    }

    /**
     * @param array<string, mixed> $challenge
     */
    private function resendWait(array $challenge): int
    {
        return max(0, strtotime((string) $challenge['last_sent_at']) + self::RESEND_COOLDOWN_SECONDS - time());
    }

    private function generateCode(): string
    {
        return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    }

    private function hashCode(int $challengeId, string $code): string
    {
        return hash_hmac('sha256', $challengeId . ':' . $code, (string) Config::getProperty('info.salt'));
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findTrustedDevice(int $clientId): ?array
    {
        $token = $_COOKIE[self::COOKIE_PREFIX . $clientId] ?? null;
        if (!is_string($token) || !preg_match('/^[a-f0-9]{64}$/', $token)) {
            return null;
        }

        $row = $this->fetchRow(
            'SELECT * FROM loginverify_device
              WHERE client_id = :c AND token_hash = :hash AND revoked_at IS NULL AND expires_at > :now',
            ['c' => $clientId, 'hash' => hash('sha256', $token), 'now' => $this->now()]
        );

        return $row === [] ? null : $row;
    }

    private function trustDevice(int $clientId, string $ip, ?string $country, string $source): void
    {
        $days = $this->getConfig()['trust_days'];
        $token = bin2hex(random_bytes(32));
        $userAgent = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);

        $this->db()->executeStatement(
            'INSERT INTO loginverify_device
                (client_id, token_hash, source, country, first_ip, last_ip, user_agent, last_used_at, expires_at, created_at)
             VALUES (:c, :hash, :source, :country, :ip, :ip, :ua, :now, :expires, :now)',
            [
                'c' => $clientId,
                'hash' => hash('sha256', $token),
                'source' => $source,
                'country' => $country,
                'ip' => $ip,
                'ua' => $userAgent,
                'now' => $this->now(),
                'expires' => $this->now($days * 86400),
            ]
        );

        $this->setTrustCookie($clientId, $token, $days);
    }

    private function setTrustCookie(int $clientId, string $token, int $days): void
    {
        $name = self::COOKIE_PREFIX . $clientId;
        $_COOKIE[$name] = $token;
        $this->di['cookie_queue']->queue(
            $name,
            $token,
            time() + $days * 86400,
            '/',
            null,
            defined('SYSTEM_URL') && str_starts_with((string) SYSTEM_URL, 'https://'),
            true,
            'Lax',
        );
    }

    private function consumeBypass(int $clientId): bool
    {
        $id = $this->db()->fetchOne(
            'SELECT id FROM loginverify_bypass WHERE client_id = :c AND used_at IS NULL AND expires_at > :now ORDER BY id DESC LIMIT 1',
            ['c' => $clientId, 'now' => $this->now()]
        );
        if (!$id) {
            return false;
        }
        $this->db()->executeStatement('UPDATE loginverify_bypass SET used_at = :now WHERE id = :id', ['now' => $this->now(), 'id' => $id]);

        return true;
    }

    /**
     * Whether the country appears in the client's sign-ins from before the
     * cutoff date, or matches the signup address.
     */
    private function isKnownCountry(int $clientId, ?string $country, string $before): bool
    {
        if ($country === null) {
            return false;
        }

        $ips = array_column($this->db()->fetchAllAssociative(
            'SELECT DISTINCT ip FROM activity_client_history
              WHERE client_id = :c AND created_at < :before AND ip IS NOT NULL LIMIT 200',
            ['c' => $clientId, 'before' => $before . ' 00:00:00']
        ), 'ip');
        $signupIp = $this->db()->fetchOne('SELECT ip FROM client WHERE id = :c', ['c' => $clientId]);
        if ($signupIp) {
            $ips[] = $signupIp;
        }

        foreach ($ips as $knownIp) {
            if ($this->countryOf((string) $knownIp) === $country) {
                return true;
            }
        }

        return false;
    }

    public function countryOf(string $ip): ?string
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return null;
        }

        try {
            $isoCode = $this->di['geoip']->get($ip)['country']['iso_code'] ?? null;

            return is_string($isoCode) && $isoCode !== '' ? $isoCode : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function findUndo(string $token): array
    {
        $this->ensureSchema();
        if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
            throw new InformationException('This link is not valid.');
        }

        $row = $this->fetchRow(
            'SELECT * FROM loginverify_email_change WHERE undo_hash = :hash AND undone_at IS NULL AND undo_expires_at > :now',
            ['hash' => hash('sha256', $token), 'now' => $this->now()]
        );
        if ($row === []) {
            throw new InformationException('This link has expired or was already used. Please contact support.');
        }

        return $row;
    }

    public function maskEmail(string $email): string
    {
        $at = strrpos($email, '@');
        if ($at === false) {
            return '***';
        }
        $local = substr($email, 0, $at);
        $visible = strlen($local) <= 2 ? substr($local, 0, 1) : substr($local, 0, 2);

        return $visible . str_repeat('*', max(3, strlen($local) - strlen($visible))) . substr($email, $at);
    }

    public function getClient(int $clientId): Client
    {
        $client = $this->di['em']->find(Client::class, $clientId);
        if (!$client instanceof Client) {
            throw new BaseException('Client not found');
        }

        return $client;
    }

    private function db(): Connection
    {
        return $this->di['em']->getConnection();
    }

    /**
     * @param array<string, mixed> $params
     *
     * @return array<string, mixed>
     */
    private function fetchRow(string $sql, array $params = []): array
    {
        return $this->db()->fetchAssociative($sql, $params) ?: [];
    }

    private function logEvent(int $clientId, string $event, ?string $ip, ?string $country): void
    {
        $this->db()->executeStatement(
            'INSERT INTO loginverify_event (client_id, event, ip, country, created_at) VALUES (:c, :e, :ip, :country, :now)',
            ['c' => $clientId, 'e' => $event, 'ip' => $ip, 'country' => $country, 'now' => $this->now()]
        );
    }

    private function now(int $offsetSeconds = 0): string
    {
        return date('Y-m-d H:i:s', time() + $offsetSeconds);
    }

    /**
     * Creates the module's tables that are missing.
     *
     * The tables are described once below and built with Doctrine's schema
     * tools, so the same definitions work on MySQL/MariaDB, PostgreSQL and
     * SQLite. MariaDB commits any open transaction before CREATE TABLE, so
     * each table is looked up first (which commits nothing) and only created
     * when missing.
     */
    public function ensureSchema(): void
    {
        $db = $this->db();
        $missing = array_diff(array_keys(self::TABLES), array_keys(self::$knownTables));
        if ($missing === []) {
            return;
        }

        $schemaManager = $db->createSchemaManager();
        foreach ($missing as $table) {
            if (!$schemaManager->tablesExist([$table])) {
                if ($db->isTransactionActive()) {
                    throw new \LogicException("Table {$table} is missing and cannot be created inside a transaction.");
                }
                $schemaManager->createTable(self::tableSchema($table));
            }
            self::$knownTables[$table] = true;
        }
    }

    /**
     * The Doctrine description of one of the module's tables.
     */
    public static function tableSchema(string $name): Table
    {
        $definition = self::TABLES[$name];
        // Only MySQL/MariaDB read these; the other platforms ignore them.
        $editor = Table::editor()
            ->setUnquotedName($name)
            ->setOptions(['engine' => 'InnoDB', 'charset' => 'utf8mb4', 'collation' => 'utf8mb4_unicode_ci']);

        foreach ($definition['columns'] as $column => $spec) {
            $columnEditor = Column::editor()
                ->setUnquotedName($column)
                ->setTypeName($spec['type'])
                ->setNotNull(!($spec['null'] ?? false))
                ->setAutoincrement($spec['autoincrement'] ?? false)
                ->setFixed($spec['fixed'] ?? false);
            if (isset($spec['length'])) {
                $columnEditor->setLength($spec['length']);
            }
            if (array_key_exists('default', $spec)) {
                $columnEditor->setDefaultValue($spec['default']);
            }
            $editor->addColumn($columnEditor->create());
        }

        $editor->addPrimaryKeyConstraint(PrimaryKeyConstraint::editor()->setUnquotedColumnNames(...$definition['primary'])->create());

        // Index names are prefixed with the table: PostgreSQL and SQLite
        // want them unique across the whole database.
        foreach ($definition['indexes'] ?? [] as $index => $columns) {
            $editor->addIndex(Index::editor()->setUnquotedName($name . '_' . $index)->setUnquotedColumnNames(...$columns)->create());
        }
        foreach ($definition['unique'] ?? [] as $index => $columns) {
            $editor->addIndex(Index::editor()->setUnquotedName($name . '_' . $index)->setType(IndexType::UNIQUE)->setUnquotedColumnNames(...$columns)->create());
        }

        return $editor->create();
    }

    private const ID = ['type' => Types::BIGINT, 'autoincrement' => true];
    private const CLIENT_ID = ['type' => Types::BIGINT];
    private const IP = ['type' => Types::STRING, 'length' => 45, 'null' => true];
    private const COUNTRY = ['type' => Types::STRING, 'length' => 2, 'fixed' => true, 'null' => true];
    private const HASH = ['type' => Types::STRING, 'length' => 64, 'fixed' => true];
    private const EMAIL = ['type' => Types::STRING, 'length' => 255];
    private const DATE = ['type' => Types::DATETIME_IMMUTABLE];
    private const DATE_NULL = ['type' => Types::DATETIME_IMMUTABLE, 'null' => true];

    /**
     * @var array<string, array{
     *     columns: array<string, array{type: string, length?: int, fixed?: bool, null?: bool, autoincrement?: bool, default?: mixed}>,
     *     primary: non-empty-list<string>,
     *     indexes?: array<string, non-empty-list<string>>,
     *     unique?: array<string, non-empty-list<string>>
     * }>
     */
    private const TABLES = [
        'loginverify_challenge' => [
            'columns' => [
                'id' => self::ID,
                'client_id' => self::CLIENT_ID,
                'purpose' => ['type' => Types::STRING, 'length' => 20],
                'code_hash' => ['type' => Types::STRING, 'length' => 64],
                'target_email' => ['type' => Types::STRING, 'length' => 255, 'null' => true],
                'ip' => self::IP,
                'country' => self::COUNTRY,
                'attempts' => ['type' => Types::INTEGER, 'default' => 0],
                'sends' => ['type' => Types::INTEGER, 'default' => 1],
                'last_sent_at' => self::DATE_NULL,
                'expires_at' => self::DATE,
                'consumed_at' => self::DATE_NULL,
                'created_at' => self::DATE_NULL,
                'updated_at' => self::DATE_NULL,
            ],
            'primary' => ['id'],
            'indexes' => ['client_purpose_created' => ['client_id', 'purpose', 'created_at']],
        ],
        'loginverify_device' => [
            'columns' => [
                'id' => self::ID,
                'client_id' => self::CLIENT_ID,
                'token_hash' => self::HASH,
                'source' => ['type' => Types::STRING, 'length' => 20],
                'country' => self::COUNTRY,
                'first_ip' => self::IP,
                'last_ip' => self::IP,
                'user_agent' => ['type' => Types::STRING, 'length' => 255, 'null' => true],
                'last_used_at' => self::DATE_NULL,
                'expires_at' => self::DATE,
                'revoked_at' => self::DATE_NULL,
                'created_at' => self::DATE_NULL,
            ],
            'primary' => ['id'],
            'indexes' => ['client_id' => ['client_id']],
            'unique' => ['token_hash' => ['token_hash']],
        ],
        'loginverify_bypass' => [
            'columns' => [
                'id' => self::ID,
                'client_id' => self::CLIENT_ID,
                'admin_id' => ['type' => Types::BIGINT, 'null' => true],
                'expires_at' => self::DATE,
                'used_at' => self::DATE_NULL,
                'created_at' => self::DATE_NULL,
            ],
            'primary' => ['id'],
            'indexes' => ['client_id' => ['client_id']],
        ],
        'loginverify_email_change' => [
            'columns' => [
                'id' => self::ID,
                'client_id' => self::CLIENT_ID,
                'old_email' => self::EMAIL,
                'new_email' => self::EMAIL,
                'undo_hash' => self::HASH,
                'undo_expires_at' => self::DATE,
                'undone_at' => self::DATE_NULL,
                'ip' => self::IP,
                'created_at' => self::DATE_NULL,
                'updated_at' => self::DATE_NULL,
            ],
            'primary' => ['id'],
            'indexes' => ['client_id' => ['client_id']],
            'unique' => ['undo_hash' => ['undo_hash']],
        ],
        'loginverify_backup_email' => [
            'columns' => [
                'client_id' => self::CLIENT_ID,
                'email' => self::EMAIL,
                'verified_at' => self::DATE_NULL,
                'created_at' => self::DATE_NULL,
                'updated_at' => self::DATE_NULL,
            ],
            'primary' => ['client_id'],
        ],
        'loginverify_event' => [
            'columns' => [
                'id' => self::ID,
                'client_id' => self::CLIENT_ID,
                'event' => ['type' => Types::STRING, 'length' => 32],
                'ip' => self::IP,
                'country' => self::COUNTRY,
                'created_at' => self::DATE,
            ],
            'primary' => ['id'],
            'indexes' => [
                'event_created' => ['event', 'created_at'],
                'client_created' => ['client_id', 'created_at'],
            ],
        ],
    ];
}
