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

        return $this->getService()->getUnverifiedChallenges();
    }

    /**
     * Let a client's next sign-in through without a code.
     *
     * @optional int $hours - how long the bypass stays usable. Default 24
     *
     * @param array<string, mixed> $data
     */
    public function bypass(array $data): bool
    {
        $this->checkPermissions('loginverify', 'manage');
        $this->di['validator']->checkRequiredParamsForArray(['client_id' => 'Client ID required'], $data);
        $admin = $this->getIdentity();
        $adminId = $admin instanceof \Box\Mod\Staff\Entity\Admin ? (int) $admin->getId() : null;

        return $this->getService()->grantBypass((int) $data['client_id'], (int) ($data['hours'] ?? 24), $adminId);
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
