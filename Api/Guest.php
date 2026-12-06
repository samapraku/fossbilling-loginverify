<?php

declare(strict_types=1);

/**
 * SPDX-License-Identifier: Apache-2.0.
 *
 * @license http://www.apache.org/licenses/LICENSE-2.0 Apache-2.0
 */

namespace Box\Mod\Loginverify\Api;

/**
 * Sign-in code step and email-change undo link, both used before sign-in.
 */
class Guest extends \FOSSBilling\Core\Api\AbstractApi
{
    /**
     * State of the sign-in waiting for its emailed code.
     *
     * @param array<string, mixed> $data
     *
     * @return array<string, mixed> - pending (bool), email (masked), expires_in, resend_in and resend_cooldown (seconds), sends_left (emails this sign-in can still send)
     */
    public function status(array $data): array
    {
        return $this->getService()->getPendingLogin();
    }

    /**
     * Finish the pending sign-in with the emailed code.
     *
     * @optional bool $remember - trust this browser so that it is not asked again. Default true
     *
     * @param array<string, mixed> $data
     *
     * @return array<string, mixed> - session data, as from client/login
     */
    public function verify(array $data): array
    {
        $this->di['validator']->checkRequiredParamsForArray(['code' => 'Code required'], $data);
        $remember = !isset($data['remember']) || filter_var($data['remember'], FILTER_VALIDATE_BOOLEAN);

        return $this->getService()->verifyLoginCode((string) $data['code'], $remember, (string) $this->getIp());
    }

    /**
     * Email a new code for the pending sign-in.
     *
     * @param array<string, mixed> $data
     */
    public function resend(array $data): bool
    {
        return $this->getService()->resendLoginCode((string) $this->getIp());
    }

    /**
     * Abandon the pending sign-in.
     *
     * @param array<string, mixed> $data
     */
    public function cancel(array $data): bool
    {
        return $this->getService()->cancelPendingLogin();
    }

    /**
     * Describe the email change that an undo link refers to.
     *
     * @param array<string, mixed> $data
     *
     * @return array<string, mixed>
     */
    public function email_change_undo_info(array $data): array
    {
        $this->di['validator']->checkRequiredParamsForArray(['hash' => 'Link required'], $data);

        return $this->getService()->getEmailChangeUndo((string) $data['hash']);
    }

    /**
     * Restore the previous email address from the link mailed to it.
     *
     * @param array<string, mixed> $data
     */
    public function email_change_undo(array $data): bool
    {
        $this->di['validator']->checkRequiredParamsForArray(['hash' => 'Link required'], $data);

        return $this->getService()->undoEmailChange((string) $data['hash'], (string) $this->getIp());
    }
}
