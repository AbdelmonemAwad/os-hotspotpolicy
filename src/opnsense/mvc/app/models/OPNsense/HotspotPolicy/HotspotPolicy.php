<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 */

namespace OPNsense\HotspotPolicy;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;

class HotspotPolicy extends BaseModel
{
    /**
     * Beside each field's own checks, for each policy changed: its destinations each one the firewall hook
     * can name in a rule - an address, a network, an interface's network, an alias of addresses, or any
     * alone - and never the firewall itself, read as the hook reads them (library Rules); its limits within
     * Rules' bounds; and no other policy for its zone. Only what was changed is judged, unless the whole
     * model is: an alias taken away after a policy named it must not keep another policy from being saved.
     * Each said on the field it is about, so the dialog shows it where it belongs.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $known = Rules::read(Config::getInstance()->toArray());
        $zones = [];
        foreach ($this->policies->policy->iterateItems() as $uuid => $row) {
            $zone = strtolower((string)$row->zone);
            $first = $zone === '' || !isset($zones[$zone]);
            $zones[$zone] = true;
            $at = 'policies.policy.' . $uuid . '.';
            if (!$first && ($validateFullModel || $row->zone->isFieldChanged())) {
                $messages->appendMessage(new Message(gettext('This zone has a policy already.'), $at . 'zone'));
            }
            if ($validateFullModel || $row->destinations->isFieldChanged()) {
                $entries = array_values(array_filter(array_map('trim', explode(',', (string)$row->destinations)), 'strlen'));
                $checked = Rules::destinations($entries, $known['aliases'], $known['interfaces']);
                foreach ($checked['errors'] as $entry => $why) {
                    $messages->appendMessage(new Message(sprintf($this->refusal($why), $entry), $at . 'destinations'));
                }
                $list = [
                    'alone' => gettext('any stands alone: it holds every other destination past this firewall.'),
                    'many' => sprintf(gettext('At most %d destinations.'), Rules::DESTINATIONS_MAX),
                    'twice' => gettext('A destination is listed twice.'),
                ];
                if (isset($list[$checked['list']])) {
                    $messages->appendMessage(new Message($list[$checked['list']], $at . 'destinations'));
                }
            }
            foreach (['download', 'upload'] as $field) {
                if (($validateFullModel || $row->$field->isFieldChanged()) && Rules::kbit((string)$row->$field) === false) {
                    $messages->appendMessage(new Message(
                        gettext('Mbit/s per client, from 0.1 to 4000, or empty for no limit.'),
                        $at . $field
                    ));
                }
            }
        }
        return $messages;
    }

    /**
     * Why a destination is refused, as a sentence with the entry in it.
     */
    private function refusal($why)
    {
        switch ($why) {
            case 'self':
                return gettext('%s is an address of this firewall: what a zone\'s clients reach on the firewall itself stays as your own rules make it.');
            case 'zero':
                return gettext('%s is every address: any is everywhere past this firewall.');
            case 'port':
                return gettext('%s is an alias of ports, not of addresses.');
            default:
                return gettext('%s is not an address, a network, an interface\'s network or an alias.');
        }
    }
}
