<?php

/**
 * SPDX-License-Identifier: Apache-2.0.
 *
 * @license http://www.apache.org/licenses/LICENSE-2.0 Apache-2.0
 */

declare(strict_types=1);

use Box\Mod\Client\Entity\Client;
use Box\Mod\Client\Event\AfterClientLoginEvent;
use Box\Mod\Loginverify\Service;
use Box\Mod\Profile\Event\BeforeClientProfileUpdateEvent;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\Platforms\MariaDBPlatform;
use Doctrine\DBAL\Platforms\MySQL80Platform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use FOSSBilling\Core\Exception\InformationException;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

use function Tests\Helpers\container;
use function Tests\Helpers\createEntity;

/**
 * A service wired to a test container with the given module config. Other
 * modules' services are looked up in $services by name. Returns the service,
 * the container and the mocked database connection.
 */
function loginverify_service(array $config = [], array $services = [], ?Client $client = null): array
{
    $di = container();
    $di['mod_config'] = $di->protect(fn (string $name): array => $config);
    $di['mod'] = $di->protect(fn (string $name): object => Mockery::mock()->shouldReceive('getConfig')->andReturn([])->getMock());

    $dbal = Mockery::mock(Doctrine\DBAL\Connection::class)->shouldIgnoreMissing();
    $dbal->shouldReceive('fetchAssociative')->andReturn(false)->byDefault();
    $dbal->shouldReceive('fetchAllAssociative')->andReturn([])->byDefault();
    $dbal->shouldReceive('fetchFirstColumn')->andReturn([])->byDefault();
    $dbal->shouldReceive('fetchOne')->andReturn(false)->byDefault();
    $dbal->shouldReceive('executeStatement')->andReturn(1)->byDefault();
    $dbal->shouldReceive('lastInsertId')->andReturn('1')->byDefault();
    // The module's tables exist, as on any installed system.
    $schemaManager = Mockery::mock(Doctrine\DBAL\Schema\AbstractSchemaManager::class);
    $schemaManager->shouldReceive('tablesExist')->andReturn(true)->byDefault();
    $dbal->shouldReceive('createSchemaManager')->andReturn($schemaManager)->byDefault();

    $em = Mockery::mock(Doctrine\ORM\EntityManagerInterface::class)->shouldIgnoreMissing();
    $em->shouldReceive('getConnection')->andReturn($dbal);
    $em->shouldReceive('find')->andReturn($client ?? loginverify_client());
    $di['em'] = $em;

    $service = new Service();
    $services['loginverify'] = $service;
    $di['mod_service'] = $di->protect(fn (string $name): object => $services[strtolower($name)] ?? Mockery::mock()->shouldIgnoreMissing());
    $service->setDi($di);

    return [$service, $di, $dbal];
}

/**
 * Makes the client's hosting order for clientsite.example visible to the
 * service's domain lookup.
 */
function loginverify_hosted_domain(Mockery\MockInterface $dbal): void
{
    $dbal->shouldReceive('fetchAllAssociative')
        ->withArgs(fn (string $sql): bool => str_contains($sql, 'FROM service_hosting'))
        ->andReturn([['sld' => 'ClientSite', 'tld' => '.example']]);
}

/**
 * Email and System services that render a template to its variables and
 * record each sendMail() call in $sent.
 *
 * @return array<string, object> services for loginverify_service()
 */
function loginverify_mailer(array &$sent, bool $templateExists = true, bool $enabled = true): array
{
    $template = Mockery::mock();
    $template->shouldReceive('isEnabled')->andReturn($enabled);
    $template->shouldReceive('getSubject')->andReturn('subject');
    $template->shouldReceive('getContent')->andReturn('content');

    $templates = Mockery::mock();
    $email = Mockery::mock();
    $email->shouldReceive('getTemplateRepository')->andReturn($templates);
    if ($templateExists) {
        $templates->shouldReceive('findOneByActionCode')->andReturn($template);
    } else {
        $templates->shouldReceive('findOneByActionCode')->andReturn(null, $template);
        $email->shouldReceive('templateBatchGenerate')->once()->andReturn(true);
    }
    $email->shouldReceive('sendMail')->andReturnUsing(function (...$args) use (&$sent): bool {
        $sent[] = $args;

        return true;
    });
    $email->shouldNotReceive('sendTemplate');

    $system = Mockery::mock();
    $system->shouldReceive('renderEmailSubjectString')->andReturnUsing(fn (string $tpl, array $vars, mixed ...$options): string => $tpl . ' ' . json_encode($vars));
    $system->shouldReceive('renderEmailTplString')->andReturnUsing(fn (string $tpl, array $vars, mixed ...$options): string => $tpl . ' ' . json_encode($vars));
    $system->shouldReceive('getParamValue')->andReturn('company@example.com');

    return ['email' => $email, 'system' => $system];
}

function loginverify_client(string $email = 'client@example.com'): Client
{
    return createEntity(Client::class, [
        'id' => 7,
        'email' => $email,
        'firstName' => 'Test',
        'lastName' => 'Client',
        'status' => Client::ACTIVE,
    ]);
}

test('config falls back to safe defaults', function (): void {
    [$service] = loginverify_service(['mode' => 'bogus', 'trust_days' => '9999', 'known_before' => 'not-a-date']);

    expect($service->getConfig())->toBe([
        'mode' => Service::MODE_OFF,
        'trust_days' => 365,
        'known_before' => '2024-01-01',
        'from_email' => '',
        'from_name' => '',
    ]);
});

test('an invalid sender address is ignored', function (): void {
    [$service] = loginverify_service(['from_email' => 'not an address', 'from_name' => ' Security ']);

    expect($service->getConfig())
        ->from_email->toBe('')
        ->from_name->toBe('Security');
});

test('code emails go out from the sender set in the settings', function (): void {
    $sent = [];
    [$service] = loginverify_service(['mode' => 'enforce', 'from_email' => 'noreply@example.com', 'from_name' => 'Security'], loginverify_mailer($sent));

    expect(fn () => $service->checkLogin(7, '203.0.113.5'))->toThrow(InformationException::class);
    expect($sent[0][1])->toBe('noreply@example.com')
        ->and($sent[0][5])->toBe('Security');
});

test('the backup address notice goes out from the sender set in the settings', function (): void {
    $email = Mockery::mock();
    $email->shouldReceive('sendTemplate')->once()->withArgs(fn (array $data): bool => $data['code'] === 'mod_loginverify_backup_email_changed'
        && $data['from'] === 'noreply@example.com'
        && $data['from_name'] === 'Security');
    [$service] = loginverify_service(['from_email' => 'noreply@example.com', 'from_name' => 'Security'], ['email' => $email]);

    (new ReflectionMethod(Service::class, 'notifyBackupEmailChange'))->invoke($service, loginverify_client(), 'backup@example.org', true, '203.0.113.5');
});

test('the sign-in listener runs before other listeners of the login event', function (): void {
    $method = new ReflectionMethod(Service::class, 'onAfterClientLogin');
    $listener = $method->getAttributes(AsEventListener::class)[0]->newInstance();

    expect($listener->priority)->toBeGreaterThan(0);
});

test('sign-in is not touched when the module is off', function (): void {
    [$service, $di, $dbal] = loginverify_service(['mode' => 'off']);
    $dbal->shouldNotReceive('executeStatement');
    $di['session']->shouldNotReceive('set');

    $service->onAfterClientLogin(new AfterClientLoginEvent(7, '203.0.113.5'));
});

test('enforce mode holds a sign-in from an unknown browser until the emailed code is entered', function (): void {
    $sent = [];
    [$service, $di] = loginverify_service(['mode' => 'enforce'], loginverify_mailer($sent), loginverify_client('someone@example.com'));
    $di['session']->shouldReceive('set')->once()->with(Service::SESSION_PENDING, ['client_id' => 7, 'challenge_id' => 1]);

    try {
        $service->onAfterClientLogin(new AfterClientLoginEvent(7, '203.0.113.5'));
        $this->fail('The sign-in was not held.');
    } catch (InformationException $e) {
        expect($e->getCode())->toBe(Service::ERROR_CODE_REQUIRED)
            ->and($e->getMessage())->toContain('so*****@example.com');
    }
    expect($sent)->toHaveCount(1)
        ->and($sent[0][0])->toBe('someone@example.com')
        ->and($sent[0][3])->toMatch('/"verification_code":"\\d{6}"/');
});

test('code emails are sent as sensitive deliveries, kept out of the queue, history and BCC', function (): void {
    $sent = [];
    [$service] = loginverify_service(['mode' => 'enforce'], loginverify_mailer($sent));

    expect(fn () => $service->checkLogin(7, '203.0.113.5'))->toThrow(InformationException::class);
    // to, from, subject, content, to name, from name, client id, admin id, send now, throw, attachment, sensitive
    expect($sent[0][1])->toBe('company@example.com')
        ->and($sent[0][6])->toBe(7)
        ->and($sent[0][8])->toBeTrue()
        ->and($sent[0]['sensitiveDelivery'])->toBeTrue();
});

test('a missing code email template is created from the module file before sending', function (): void {
    $sent = [];
    [$service] = loginverify_service(['mode' => 'enforce'], loginverify_mailer($sent, templateExists: false));

    expect(fn () => $service->checkLogin(7, '203.0.113.5'))->toThrow(InformationException::class);
    expect($sent)->toHaveCount(1);
});

test('no code email goes out when staff disabled its template', function (): void {
    $sent = [];
    [$service] = loginverify_service(['mode' => 'enforce'], loginverify_mailer($sent, enabled: false));

    expect(fn () => $service->checkLogin(7, '203.0.113.5'))->toThrow(InformationException::class);
    expect($sent)->toBe([]);
});

test('enforce mode stops emailing codes once the hourly cap for the account is reached', function (): void {
    $sent = [];
    [$service, , $dbal] = loginverify_service(['mode' => 'enforce'], loginverify_mailer($sent));
    $dbal->shouldReceive('fetchOne')->andReturnUsing(fn (string $sql): mixed => str_contains($sql, 'SUM(sends)')
        ? (string) Service::MAX_LOGIN_CODES_PER_HOUR
        : false);

    expect(fn () => $service->checkLogin(7, '203.0.113.5'))
        ->toThrow(InformationException::class, 'Too many sign-in attempts');
    expect($sent)->toBe([]);
});

test('monitor mode never holds a sign-in', function (): void {
    [$service, $di] = loginverify_service(['mode' => 'monitor']);
    $di['session']->shouldNotReceive('set');

    $service->checkLogin(7, '203.0.113.5');
    expect(true)->toBeTrue();
});

test('a code cannot be checked without a sign-in waiting for it', function (): void {
    [$service] = loginverify_service(['mode' => 'enforce']);

    expect(fn () => $service->verifyLoginCode('123456', true, '203.0.113.5'))
        ->toThrow(InformationException::class, 'Your sign-in has expired');
});

test('the profile form cannot change the email address', function (): void {
    [$service] = loginverify_service(['mode' => 'enforce'], [], loginverify_client('client@example.com'));

    expect(fn () => $service->onBeforeClientProfileUpdate(new BeforeClientProfileUpdateEvent(7, ['email' => 'other@example.com'])))
        ->toThrow(InformationException::class, 'Sign-in security');
    expect(fn () => $service->onBeforeClientProfileUpdate(new BeforeClientProfileUpdateEvent(7, ['email' => 'Client@Example.com'])))
        ->not->toThrow(InformationException::class);
});

test('an email change needs the current password', function (): void {
    [$service, $di] = loginverify_service(['mode' => 'enforce']);
    $di['password'] = Mockery::mock()->shouldReceive('verify')->andReturnFalse()->getMock();

    expect(fn () => $service->requestEmailChange(loginverify_client(), 'new@example.com', 'wrong', '203.0.113.5'))
        ->toThrow(InformationException::class, 'Current password incorrect');
});

test('email addresses are masked for display', function (string $email, string $masked): void {
    [$service] = loginverify_service();

    expect($service->maskEmail($email))->toBe($masked);
})->with([
    ['someone1@example.com', 'so******@example.com'],
    ['ab@example.com', 'a***@example.com'],
    ['not-an-email', '***'],
]);

test('private and reserved addresses have no country', function (): void {
    [$service] = loginverify_service();

    expect($service->countryOf('10.0.0.1'))->toBeNull()
        ->and($service->countryOf('127.0.0.1'))->toBeNull()
        ->and($service->countryOf('not-an-ip'))->toBeNull();
});

test('a remembered browser is renewed on each sign-in', function (): void {
    [$service, $di, $dbal] = loginverify_service(['mode' => 'enforce', 'trust_days' => 15]);
    $token = str_repeat('a', 64);
    $_COOKIE[Service::COOKIE_PREFIX . 7] = $token;
    $dbal->shouldReceive('fetchAssociative')->andReturn(['id' => 3, 'country' => null]);
    $dbal->shouldReceive('executeStatement')->once()
        ->withArgs(fn (string $sql, array $params): bool => str_contains($sql, 'expires_at = :expires')
            && abs(strtotime($params['expires']) - (time() + 15 * 86400)) < 5)
        ->andReturn(1);
    $dbal->shouldReceive('executeStatement')->andReturn(1);
    $cookies = Mockery::mock();
    $cookies->shouldReceive('queue')->once()->withArgs(fn (string $name, string $value, int $expires): bool => $name === Service::COOKIE_PREFIX . 7
        && $value === $token
        && abs($expires - (time() + 15 * 86400)) < 5);
    $di['cookie_queue'] = $cookies;

    $service->checkLogin(7, '203.0.113.5');
    unset($_COOKIE[Service::COOKIE_PREFIX . 7]);
});

test('a remembered browser is honoured when the address shows another country', function (): void {
    [$service, $di, $dbal] = loginverify_service(['mode' => 'enforce', 'trust_days' => 15]);
    $_COOKIE[Service::COOKIE_PREFIX . 7] = str_repeat('a', 64);
    $di['geoip'] = Mockery::mock()->shouldReceive('get')->andReturn(['country' => ['iso_code' => 'US']])->getMock();
    $dbal->shouldReceive('fetchAssociative')->andReturn(['id' => 3, 'country' => 'GH']);
    $dbal->shouldReceive('executeStatement')->once()
        ->withArgs(fn (string $sql): bool => str_contains($sql, 'expires_at = :expires'))->andReturn(1);
    $dbal->shouldReceive('executeStatement')->andReturn(1);
    $di['cookie_queue'] = Mockery::mock()->shouldIgnoreMissing();
    $di['session']->shouldNotReceive('set');

    $service->checkLogin(7, '8.8.8.8');
    unset($_COOKIE[Service::COOKIE_PREFIX . 7]);
});

test('the sign-in this module finishes is not held again', function (): void {
    $clientService = Mockery::mock()->shouldIgnoreMissing();
    $clientService->shouldReceive('toSessionArray')->andReturn(['id' => 7]);
    [$service, $di] = loginverify_service(['mode' => 'enforce'], ['client' => $clientService]);
    $di['session']->shouldNotReceive('set')->with(Service::SESSION_PENDING, Mockery::any());
    $dispatched = [];
    $di['event_dispatcher'] = Mockery::mock()->shouldReceive('dispatch')->andReturnUsing(function (object $event) use ($service, &$dispatched): object {
        $dispatched[] = $event;
        $service->onAfterClientLogin($event);

        return $event;
    })->getMock();

    $method = new ReflectionMethod(Service::class, 'completeLogin');
    expect($method->invoke($service, loginverify_client(), '203.0.113.5'))->toBe(['id' => 7])
        ->and($dispatched)->toHaveCount(1)
        ->and($dispatched[0])->toBeInstanceOf(AfterClientLoginEvent::class);
});

test('a backup address is required when the email is at a domain hosted here', function (string $email, bool $required): void {
    [$service, , $dbal] = loginverify_service();
    loginverify_hosted_domain($dbal);
    $client = createEntity(Client::class, ['id' => 7, 'email' => $email]);

    expect($service->isBackupEmailRequired($client))->toBe($required);
})->with([
    'hosted here' => ['info@ClientSite.example', true],
    'elsewhere' => ['someone1@example.com', false],
]);

test('a backup address must be elsewhere and different from the main one', function (string $backup, string $message): void {
    [$service, $di, $dbal] = loginverify_service(['mode' => 'enforce']);
    $di['password'] = Mockery::mock()->shouldReceive('verify')->andReturnTrue()->getMock();
    loginverify_hosted_domain($dbal);
    $client = createEntity(Client::class, ['id' => 7, 'email' => 'info@clientsite.example', 'pass' => 'hash']);

    expect(fn () => $service->requestBackupEmail($client, $backup, 'secret', '203.0.113.5'))
        ->toThrow(InformationException::class, $message);
})->with([
    'hosted here' => ['other@clientsite.example', 'must not be at a domain hosted'],
    'same address' => ['INFO@clientsite.example', 'must be different from your main address'],
]);

test('sign-in codes also go to the backup address', function (): void {
    $sent = [];
    [$service, , $dbal] = loginverify_service(['mode' => 'enforce'], loginverify_mailer($sent), loginverify_client('someone@example.com'));
    $dbal->shouldReceive('fetchOne')->andReturnUsing(fn (string $sql): mixed => str_contains($sql, 'loginverify_backup_email')
        ? 'someone2@example.com'
        : false);

    expect(fn () => $service->checkLogin(7, '203.0.113.5'))
        ->toThrow(InformationException::class, 'so*****@example.com and so******@example.com');
    expect(array_column($sent, 0))->toBe(['someone@example.com', 'someone2@example.com'])
        ->and(array_column($sent, 'sensitiveDelivery'))->toBe([true, true]);
});

test('signing all clients out ends client sessions only', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchAllAssociative')->andReturn([
        ['id' => 'client', 'content' => '_sf2_attributes|' . serialize(['client_id' => 7])],
        ['id' => 'admin', 'content' => '_sf2_attributes|' . serialize(['admin' => ['id' => 1]])],
        ['id' => 'guest', 'content' => '_sf2_attributes|' . serialize([])],
        ['id' => 'empty', 'content' => ''],
    ]);
    $dbal->shouldReceive('executeStatement')->once()
        ->with('DELETE FROM session WHERE id = :id', ['id' => 'client'])->andReturn(1);

    expect($service->signOutAllClients())->toBe(1);
});

test('the login code step and dashboard card are registered as widgets', function (): void {
    [$service] = loginverify_service();

    expect(array_column($service->getWidgets(), 'slot'))
        ->toBe(['client.page.login.form.after', 'client.index.dashboard.client.after']);
});

test('staff can name the client for a bypass by email address', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchOne')->once()
        ->withArgs(fn (string $sql, array $params): bool => str_contains($sql, 'FROM client') && $params['e'] === 'someone@example.com')
        ->andReturn('42');

    expect($service->findClientId(' someone@example.com '))->toBe(42);
});

test('a bypass for an unknown email address is refused', function (): void {
    [$service] = loginverify_service();

    expect(fn () => $service->findClientId('nobody@example.com'))
        ->toThrow(InformationException::class, 'No client has the email address nobody@example.com');
});

test('the settings page can tell whether a client ID exists', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchOne')
        ->withArgs(fn (string $sql, array $params): bool => str_contains($sql, 'FROM client') && $params['id'] === 42)
        ->andReturn(1);

    expect($service->clientExists(42))->toBeTrue()
        ->and($service->clientExists(7))->toBeFalse()
        ->and($service->clientExists(0))->toBeFalse();
});

test('the bypass list shows whether each bypass is waiting, used or ended', function (): void {
    [$service, , $dbal] = loginverify_service();
    $later = date('Y-m-d H:i:s', time() + 3600);
    $earlier = date('Y-m-d H:i:s', time() - 3600);
    $dbal->shouldReceive('fetchAllAssociative')->andReturn([
        ['id' => 3, 'expires_at' => $later, 'used_at' => null],
        ['id' => 2, 'expires_at' => $later, 'used_at' => $earlier],
        ['id' => 1, 'expires_at' => $earlier, 'used_at' => null],
    ]);

    expect(array_column($service->getBypasses(), 'status', 'id'))->toBe([3 => 'waiting', 2 => 'used', 1 => 'ended']);
});

test('cancelling a waiting bypass ends it and logs who it was for', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchOne')->andReturn('7');
    $dbal->shouldReceive('executeStatement')->once()
        ->withArgs(fn (string $sql, array $params): bool => str_starts_with($sql, 'UPDATE loginverify_bypass SET expires_at') && $params['id'] === 5)
        ->andReturn(1);
    $dbal->shouldReceive('executeStatement')->once()
        ->withArgs(fn (string $sql, array $params): bool => str_contains($sql, 'INSERT INTO loginverify_event') && $params['c'] === 7 && $params['e'] === 'bypass_cancelled')
        ->andReturn(1);

    expect($service->cancelBypass(5))->toBeTrue();
});

test('a bypass that was used or has ended cannot be cancelled', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldNotReceive('executeStatement');

    expect(fn () => $service->cancelBypass(5))->toThrow(InformationException::class, 'already used or has ended');
});

test('the tables can be created on every database FOSSBilling supports', function (Doctrine\DBAL\Platforms\AbstractPlatform $platform, bool $mysql): void {
    $tables = ['loginverify_challenge', 'loginverify_device', 'loginverify_bypass', 'loginverify_email_change', 'loginverify_backup_email', 'loginverify_event'];
    $indexNames = [];

    foreach ($tables as $name) {
        $table = Service::tableSchema($name);
        $sql = implode(";\n", $platform->getCreateTableSQL($table));

        expect($sql)->toContain('CREATE TABLE ' . $name);
        if ($mysql) {
            expect($sql)->toContain('ENGINE = InnoDB')->toContain('utf8mb4_unicode_ci');
        } else {
            expect($sql)->not->toContain('AUTO_INCREMENT')->not->toContain('ENGINE');
        }
        foreach ($table->getIndexes() as $index) {
            if (!$index->isPrimary()) {
                $indexNames[] = $index->getName();
            }
        }
    }

    // PostgreSQL and SQLite need index names that are unique across the database.
    expect($indexNames)->toBe(array_unique($indexNames));
})->with([
    'MySQL' => [new MySQL80Platform(), true],
    'MariaDB' => [new MariaDBPlatform(), true],
    'PostgreSQL' => [new PostgreSQLPlatform(), false],
    'SQLite' => [new SQLitePlatform(), false],
]);

test('a verified backup address replaces the earlier one', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchOne')->with(Mockery::pattern('/FROM loginverify_backup_email/'), Mockery::any())->andReturn(1);
    $dbal->shouldReceive('executeStatement')->once()
        ->withArgs(fn (string $sql, array $params): bool => str_starts_with($sql, 'UPDATE loginverify_backup_email') && $params['email'] === 'new@example.org')
        ->andReturn(1);

    (new ReflectionMethod(Service::class, 'saveBackupEmail'))->invoke($service, 7, 'new@example.org');
});

test('a first backup address is inserted, and updated if another request got there first', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('executeStatement')->once()
        ->withArgs(fn (string $sql): bool => str_contains($sql, 'INSERT INTO loginverify_backup_email'))
        ->andThrow(Mockery::mock(UniqueConstraintViolationException::class));
    $dbal->shouldReceive('executeStatement')->once()
        ->withArgs(fn (string $sql): bool => str_starts_with($sql, 'UPDATE loginverify_backup_email'))
        ->andReturn(1);

    (new ReflectionMethod(Service::class, 'saveBackupEmail'))->invoke($service, 7, 'new@example.org');
});

test('codes never entered list each client once with all their countries', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchAllAssociative')
        ->withArgs(fn (string $sql): bool => str_contains($sql, 'COUNT(*) AS codes_sent'))
        ->andReturn([
            ['client_id' => 7, 'email' => 'a@example.com', 'client_country' => 'gh', 'codes_sent' => 3, 'last_sent' => '2026-12-05 10:00:00'],
            ['client_id' => 8, 'email' => 'b@example.com', 'client_country' => 'GH', 'codes_sent' => 1, 'last_sent' => '2026-12-04 10:00:00'],
            ['client_id' => 9, 'email' => 'c@example.com', 'client_country' => '', 'codes_sent' => 1, 'last_sent' => '2026-12-03 10:00:00'],
        ]);
    $dbal->shouldReceive('fetchAllAssociative')
        ->withArgs(fn (string $sql): bool => str_contains($sql, 'SELECT DISTINCT ch.client_id, ch.country'))
        ->andReturn([
            ['client_id' => 7, 'country' => 'GH'], ['client_id' => 7, 'country' => 'BR'],
            ['client_id' => 8, 'country' => 'GH'],
            ['client_id' => 9, 'country' => 'US'],
        ]);

    $rows = $service->getUnverifiedChallenges();

    expect($rows[0])->toMatchArray(['countries' => 'BR,GH', 'client_country' => 'GH', 'other_country' => true])
        ->and($rows[1])->toMatchArray(['countries' => 'GH', 'other_country' => false])
        // Without a country on file there is nothing to compare with.
        ->and($rows[2])->toMatchArray(['countries' => 'US', 'client_country' => null, 'other_country' => false]);
});

test('codes followed by a sign-in from the same IP address are left out of the list', function (): void {
    [$service, , $dbal] = loginverify_service();
    $queries = [];
    $dbal->shouldReceive('fetchAllAssociative')->andReturnUsing(function (string $sql) use (&$queries): array {
        $queries[] = $sql;

        return [];
    });
    $dbal->shouldReceive('fetchOne')->andReturnUsing(function (string $sql) use (&$queries): int {
        $queries[] = $sql;

        return 0;
    });

    $service->getUnverifiedChallenges();
    $service->countUnverifiedClients();

    // An empty page skips the country lookup.
    expect($queries)->toHaveCount(2)->each->toContain('e.ip = ch.ip AND e.created_at > ch.created_at');
});

test('the list total counts every client, not only those shown', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchOne')->withArgs(fn (string $sql): bool => str_contains($sql, 'COUNT(DISTINCT ch.client_id)'))->andReturn('250');

    expect($service->countUnverifiedClients())->toBe(250);
});

test('the bypass list joins the client name from its parts', function (): void {
    [$service, , $dbal] = loginverify_service();
    $dbal->shouldReceive('fetchAllAssociative')->andReturn([
        ['id' => 1, 'client_id' => 7, 'email' => 'a@example.com', 'first_name' => 'Ama', 'last_name' => null, 'admin_name' => 'Staff', 'created_at' => '2026-12-05 10:00:00', 'expires_at' => '2000-01-01 00:00:00', 'used_at' => null],
    ]);

    $row = $service->getBypasses()[0];

    expect($row['client_name'])->toBe('Ama')
        ->and($row)->not->toHaveKey('first_name');
});

test('the never-entered list can be searched by client ID, email address or name', function (): void {
    [$service, , $dbal] = loginverify_service();
    $calls = [];
    $dbal->shouldReceive('fetchOne')->andReturnUsing(function (string $sql, array $params) use (&$calls): int {
        $calls[] = [$sql, $params];

        return 0;
    });

    $service->countUnverifiedClients(' 50%_off! ');
    $service->countUnverifiedClients('1470');

    [$sql, $params] = $calls[0];
    expect($sql)->toContain("LOWER(c.email) LIKE :q ESCAPE '!'")->toContain('LOWER(c.first_name) LIKE :q')->not->toContain('c.id = :client')
        // The wildcards someone types are searched for literally.
        ->and($params['q'])->toBe('%50!%!_off!!%');
    [$sql, $params] = $calls[1];
    expect($sql)->toContain('c.id = :client OR')
        ->and($params['client'])->toBe(1470);
});

test('the never-entered list comes a page at a time', function (): void {
    [$service, , $dbal] = loginverify_service();
    $pages = [];
    $dbal->shouldReceive('fetchOne')->andReturn('45');
    $dbal->shouldReceive('fetchAllAssociative')->andReturnUsing(function (string $sql) use (&$pages): array {
        preg_match('/LIMIT (\d+) OFFSET (\d+)/', $sql, $m);
        $pages[] = [(int) $m[1], (int) $m[2]];

        return [];
    });

    $second = $service->getUnverifiedPage(2);
    // Past the end, or nonsense, lands on the last or first page.
    $last = $service->getUnverifiedPage(99);
    $first = $service->getUnverifiedPage(-3, ' ');

    expect($second)->toMatchArray(['total' => 45, 'page' => 2, 'pages' => 3, 'per_page' => Service::UNVERIFIED_PER_PAGE, 'search' => ''])
        ->and($last['page'])->toBe(3)
        ->and($first['page'])->toBe(1)
        ->and($pages)->toBe([[20, 20], [20, 40], [20, 0]]);
});

test('a waiting sign-in reports how long until another code can be sent and how many are left', function (int $sends, int $sentAgo, int $resendIn, int $sendsLeft): void {
    [$service, $di, $dbal] = loginverify_service(['mode' => 'enforce']);
    $di['session']->shouldReceive('get')->with(Service::SESSION_PENDING)->andReturn(['client_id' => 7, 'challenge_id' => 3]);
    $dbal->shouldReceive('fetchAssociative')->andReturn([
        'id' => 3,
        'client_id' => 7,
        'attempts' => 0,
        'sends' => $sends,
        'consumed_at' => null,
        'last_sent_at' => date('Y-m-d H:i:s', time() - $sentAgo),
        'expires_at' => date('Y-m-d H:i:s', time() + 300),
    ]);

    expect($service->getPendingLogin())
        ->pending->toBeTrue()
        ->resend_in->toBeBetween($resendIn - 1, $resendIn)
        ->resend_cooldown->toBe(Service::RESEND_COOLDOWN_SECONDS)
        ->sends_left->toBe($sendsLeft);
})->with([
    'just sent' => [1, 0, 60, 2],
    'sent 45 seconds ago' => [1, 45, 15, 2],
    'wait over, one resend left' => [2, 90, 0, 1],
    'every email used' => [3, 90, 0, 0],
]);
