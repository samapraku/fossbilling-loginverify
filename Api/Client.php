<?php

declare(strict_types=1);

/**
 * SPDX-License-Identifier: Apache-2.0.
 *
 * @license http://www.apache.org/licenses/LICENSE-2.0 Apache-2.0
 */

namespace Box\Mod\Loginverify\Api;

/**
 * Email address change confirmed with a code sent to the new address.
 */
class Client extends \FOSSBilling\Core\Api\AbstractApi
{
    /**
     * Email a confirmation code to the new address.
     *
     * @param array<string, mixed> $data
     */
    public function email_change_request(array $data): bool
    {
        $required = [
            'email' => 'New email address required',
            'password' => 'Current password required',
        ];
        $this->di['validator']->checkRequiredParamsForArray($required, $data);

        return $this->getService()->requestEmailChange($this->getClient(), (string) $data['email'], (string) $data['password'], (string) $this->getIp());
    }

    /**
     * Change the email address once the code sent to it is entered.
     *
     * @param array<string, mixed> $data
     */
    public function email_change_confirm(array $data): bool
    {
        $this->di['validator']->checkRequiredParamsForArray(['code' => 'Code required'], $data);

        return $this->getService()->confirmEmailChange($this->getClient(), (string) $data['code'], (string) $this->getIp());
    }

    /**
     * The backup address for sign-in codes, and whether one is required.
     *
     * @param array<string, mixed> $data
     *
     * @return array{email: ?string, required: bool}
     */
    public function backup_email_get(array $data): array
    {
        return $this->getService()->getBackupEmailStatus($this->getClient());
    }

    /**
     * Email a confirmation code to a new backup address.
     *
     * @param array<string, mixed> $data
     */
    public function backup_email_request(array $data): bool
    {
        $required = [
            'email' => 'Backup email address required',
            'password' => 'Current password required',
        ];
        $this->di['validator']->checkRequiredParamsForArray($required, $data);

        return $this->getService()->requestBackupEmail($this->getClient(), (string) $data['email'], (string) $data['password'], (string) $this->getIp());
    }

    /**
     * Save the backup address once the code sent to it is entered.
     *
     * @param array<string, mixed> $data
     */
    public function backup_email_confirm(array $data): bool
    {
        $this->di['validator']->checkRequiredParamsForArray(['code' => 'Code required'], $data);

        return $this->getService()->confirmBackupEmail($this->getClient(), (string) $data['code'], (string) $this->getIp());
    }

    /**
     * Remove the backup address.
     *
     * @param array<string, mixed> $data
     */
    public function backup_email_remove(array $data): bool
    {
        $this->di['validator']->checkRequiredParamsForArray(['password' => 'Current password required'], $data);

        return $this->getService()->removeBackupEmail($this->getClient(), (string) $data['password'], (string) $this->getIp());
    }

    private function getClient(): \Box\Mod\Client\Entity\Client
    {
        $identity = $this->getIdentity();
        if (!$identity instanceof \Box\Mod\Client\Entity\Client) {
            throw new \FOSSBilling\Core\Exception\BaseException('Client not found');
        }

        return $identity;
    }
}
