<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). Any copy, port,
 * translation or rewrite of this file, by any person or tool, must keep these lines and the
 * BSD-2-Clause licence text; removing them infringes the author's copyright.
 */

namespace OPNsense\HotspotPolicy\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'hotspotpolicy';
    protected static $internalModelClass = '\OPNsense\HotspotPolicy\HotspotPolicy';

    /**
     * Settings' save: the general section alone. A policy is saved through its own dialog, and a policy's
     * record of its pipes is apply.php's to write - a save that carried one could name another's pipe.
     */
    public function setAction()
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $post = $this->request->getPost(static::$internalModelName);
            $general = is_array($post) && is_array($post['general'] ?? null) ? $post['general'] : [];
            $this->getModel()->setNodes(['general' => $general]);
            $result = $this->validate();
            if (empty($result['result'])) {
                return $this->save(false, true);
            }
        }
        return $result;
    }

    /* the policies, a zone each */

    public function searchPoliciesAction()
    {
        return $this->searchBase('policies.policy', ['enabled', 'zone', 'destinations', 'download', 'upload', 'inspect',
            'description'],
            'zone');
    }

    public function getPolicyAction($uuid = null)
    {
        return $this->getBase('policy', 'policies.policy', $uuid);
    }

    public function addPolicyAction()
    {
        return $this->addBase('policy', 'policies.policy', ['pipes' => '']);
    }

    /**
     * A policy saved from its dialog: its record of its pipes stays what Apply wrote, whatever is posted.
     */
    public function setPolicyAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('policies.policy.' . $uuid);
        return $this->setBase('policy', 'policies.policy', $uuid, ['pipes' => $node !== null ? (string)$node->pipes : '']);
    }

    public function delPolicyAction($uuid)
    {
        return $this->delBase('policies.policy', $uuid);
    }

    public function togglePolicyAction($uuid, $enabled = null)
    {
        return $this->toggleBase('policies.policy', $uuid, $enabled);
    }
}
