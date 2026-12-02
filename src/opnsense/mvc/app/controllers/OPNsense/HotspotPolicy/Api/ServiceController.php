<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). Any copy, port,
 * translation or rewrite of this file, by any person or tool, must keep these lines and the
 * BSD-2-Clause licence text; removing them infringes the author's copyright.
 */

namespace OPNsense\HotspotPolicy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    private function json($action, $params = null)
    {
        $backend = new Backend();
        $text = $params === null ? $backend->configdRun('hotspotpolicy ' . $action) :
            $backend->configdpRun('hotspotpolicy ' . $action, $params);
        $result = json_decode((string)$text, true);
        return is_array($result) && !array_is_list($result) ? $result :
            ['status' => 'failed', 'errors' => [gettext('No answer could be read.')]];
    }

    /**
     * the cards, the lines under them and each policy's state for the grid
     */
    public function statusAction()
    {
        return $this->json('status');
    }

    /**
     * The settings saved put into the firewall, in this order: each zone's pipes made, written or taken out
     * and the shaper reloaded (apply.php); the filter reloaded, so the hook registers each zone's rules as
     * saved; then the connections a changed policy no longer allows cut (cut.py, settled point nq9). When the
     * first step failed - a pipe a rule would name that dummynet does not hold, or the models refused a
     * change - nothing more is done: the rules in force stay as they were.
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return $this->carry($this->json('apply'));
    }

    /**
     * One policy's pipes that were changed by hand taken back - made again as the plugin makes them (nq7:
     * only when the owner asks) - and then the rest of an Apply.
     */
    public function reclaimAction($uuid = null)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $uuid = (string)$uuid;
        if (!preg_match('/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/', $uuid)) {
            return ['status' => 'failed', 'errors' => [gettext('No such policy.')]];
        }
        return $this->carry($this->json('reclaim', [$uuid]));
    }

    private function carry(array $result)
    {
        if (($result['status'] ?? '') !== 'ok') {
            return $result;
        }
        (new Backend())->configdRun('filter reload skip_alias');
        $result['cut'] = $this->json('cut');
        return $result;
    }
}
