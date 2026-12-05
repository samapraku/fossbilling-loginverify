<?php

declare(strict_types=1);

/**
 * SPDX-License-Identifier: Apache-2.0.
 *
 * @license http://www.apache.org/licenses/LICENSE-2.0 Apache-2.0
 */

namespace Box\Mod\Loginverify\Api;

/**
 * Login verification management.
 */
class Admin extends \FOSSBilling\Core\Api\AbstractApi
{
    /**
     * Event counts for the last 24 hours and 7 days.
     *
     * @param array<string, mixed> $data
     *
     * @return list<array<string, mixed>>
     */
    public function stats(array $data): array
    {
        $this->checkPermissions('loginverify', 'view');

        return $this->getService()->getStats();
    }

    /**
     * Accounts sent a sign-in code in the last 7 days that never entered one.
     *
     * @param array<string, mixed> $data
     *
     * @return list<array<string, mixed>>
     */
    public function unverified(array $data): array
    {
        $this->checkPermissions('loginverify', 'view');

        return $this->getService()->getUnverifiedChallenges((int) ($data['page'] ?? 1), (string) ($data['search'] ?? ''));
    }

    /**
     * How many clients the unverified list has in all.
     *
     * @param array<string, mixed> $data
     *                                   - string $search - optional; a client ID, or part of an email address or name
     */
    public function unverified_total(array $data): int
    {
        $this->checkPermissions('loginverify', 'view');

        return $this->getService()->countUnverifiedClients((string) ($data['search'] ?? ''));
    }

    /**
     * One page of the unverified list, with its total and page count.
     *
     * @param array<string, mixed> $data
     *                                   - int    $page   - optional; default 1
     *                                   - string $search - optional; a client ID, or part of an email address or name
     *
     * @return array{list: list<array<string, mixed>>, total: int, page: int, pages: int, per_page: int, search: string}
     */
    public function unverified_list(array $data): array
    {
        $this->checkPermissions('loginverify', 'view');

        return $this->getService()->getUnverifiedPage((int) ($data['page'] ?? 1), (string) ($data['search'] ?? ''));
    }

    /**
     * Let a client's next sign-in through without a code.
     *
     * @param array<string, mixed> $data
     *                                   - int    $client_id - the client, or:
     *                                   - string $client    - the client's ID or email address
     *                                   - int    $hours     - optional; how long the bypass stays usable. Default 24
     */
    public function bypass(array $data): bool
    {
        $this->checkPermissions('loginverify', 'manage');
        $client = trim((string) ($data['client_id'] ?? $data['client'] ?? ''));
        if ($client === '') {
            throw new \FOSSBilling\Core\Exception\InformationException('Enter the client ID or email address');
        }
        $admin = $this->getIdentity();
        $adminId = $admin instanceof \Box\Mod\Staff\Entity\Admin ? (int) $admin->getId() : null;
        $service = $this->getService();

        return $service->grantBypass($service->findClientId($client), (int) ($data['hours'] ?? 24), $adminId);
    }

    /**
     * Bypasses granted in the last 30 days and whether each is still waiting,
     * used or ended.
     *
     * @param array<string, mixed> $data
     *
     * @return list<array<string, mixed>>
     */
    public function bypasses(array $data): array
    {
        $this->checkPermissions('loginverify', 'view');

        return $this->getService()->getBypasses();
    }

    /**
     * Cancel a bypass that was not used yet.
     *
     * @param array<string, mixed> $data
     */
    public function bypass_cancel(array $data): bool
    {
        $this->checkPermissions('loginverify', 'manage');
        $this->di['validator']->checkRequiredParamsForArray(['id' => 'Bypass ID required'], $data);

        return $this->getService()->cancelBypass((int) $data['id']);
    }

    /**
     * Browsers trusted for a client.
     *
     * @param array<string, mixed> $data
     *
     * @return list<array<string, mixed>>
     */
    public function devices(array $data): array
    {
        $this->checkPermissions('loginverify', 'view');
        $this->di['validator']->checkRequiredParamsForArray(['client_id' => 'Client ID required'], $data);

        return $this->getService()->getDevices((int) $data['client_id']);
    }

    /**
     * @param array<string, mixed> $data
     */
    public function device_revoke(array $data): bool
    {
        $this->checkPermissions('loginverify', 'manage');
        $this->di['validator']->checkRequiredParamsForArray(['id' => 'Device ID required'], $data);

        return $this->getService()->revokeDevice((int) $data['id']);
    }

    /**
     * @param array<string, mixed> $data
     */
    public function devices_revoke_all(array $data): bool
    {
        $this->checkPermissions('loginverify', 'manage');
        $this->di['validator']->checkRequiredParamsForArray(['client_id' => 'Client ID required'], $data);

        return $this->getService()->revokeDevices((int) $data['client_id']);
    }

    /**
     * Whether a client with this ID exists, so the settings page can say so
     * instead of failing on a mistyped ID.
     *
     * @param array<string, mixed> $data
     */
    public function client_exists(array $data): bool
    {
        $this->checkPermissions('loginverify', 'view');

        return $this->getService()->clientExists((int) ($data['client_id'] ?? 0));
    }

    /**
     * A client's backup address for sign-in codes.
     *
     * @param array<string, mixed> $data
     *
     * @return array{email: ?string, required: bool}
     */
    public function backup_email(array $data): array
    {
        $this->checkPermissions('loginverify', 'view');
        $this->di['validator']->checkRequiredParamsForArray(['client_id' => 'Client ID required'], $data);

        return $this->getService()->getBackupEmailStatus($this->getService()->getClient((int) $data['client_id']));
    }

    /**
     * Remove a client's backup address, e.g. after the client lost access to it.
     *
     * @param array<string, mixed> $data
     */
    public function backup_email_remove(array $data): bool
    {
        $this->checkPermissions('loginverify', 'manage');
        $this->di['validator']->checkRequiredParamsForArray(['client_id' => 'Client ID required'], $data);

        return $this->getService()->adminRemoveBackupEmail((int) $data['client_id']);
    }

    /**
     * Sign every client out.
     *
     * @param array<string, mixed> $data
     *
     * @return int - number of sessions ended
     */
    public function sign_out_all_clients(array $data): int
    {
        $this->checkPermissions('loginverify', 'manage');

        return $this->getService()->signOutAllClients();
    }
}
