<?php

declare(strict_types=1);

/**
 * SPDX-License-Identifier: Apache-2.0.
 *
 * @license http://www.apache.org/licenses/LICENSE-2.0 Apache-2.0
 */

namespace Box\Mod\Loginverify\Controller;

use FOSSBilling\Core\Container\InjectionAwareInterface;
use FOSSBilling\Core\Exception\InformationException;
use FOSSBilling\Core\Http\App;

class Client implements InjectionAwareInterface
{
    protected ?\Pimple\Container $di = null;

    public function setDi(\Pimple\Container $di): void
    {
        $this->di = $di;
    }

    public function getDi(): ?\Pimple\Container
    {
        return $this->di;
    }

    public function register(App &$app): void
    {
        $app->get('/loginverify', 'get_security', [], static::class);
        $app->get('/loginverify/undo/:hash', 'get_undo', ['hash' => '[a-f0-9]+'], static::class);
    }

    /**
     * Email address and backup address, both changed with a code sent to the
     * new address.
     */
    public function get_security(App $app): string
    {
        $this->di['is_client_logged'];

        return $app->render('mod_loginverify_security');
    }

    /**
     * Page behind the link mailed to the old address after an email change.
     * It only shows a button: the change is undone by a POST, so that mail
     * scanners that open links cannot trigger it.
     */
    public function get_undo(App $app, string $hash): string
    {
        try {
            $undo = $this->di['mod_service']('loginverify')->getEmailChangeUndo($hash);
            $error = null;
        } catch (InformationException $e) {
            $undo = null;
            $error = $e->getMessage();
        }

        return $app->render('mod_loginverify_undo', ['hash' => $hash, 'undo' => $undo, 'undo_error' => $error]);
    }
}
