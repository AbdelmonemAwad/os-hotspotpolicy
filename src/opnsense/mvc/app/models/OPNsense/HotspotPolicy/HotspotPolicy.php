<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). These lines bind
 * every copy of this file and every work made from it or from any part of it, whole or in excerpt:
 * a port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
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
     *
     * One policy a zone: the zones are gathered first, and every policy that shares its zone with another
     * is told when its own zone or switch is what changed - wherever it stands in the list. The hook gives
     * a zone to its first policy switched on, so a policy higher in the list moved to a zone that has one
     * would otherwise take the zone from it with no word.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $known = Rules::read(Config::getInstance()->toArray());
        $byZone = [];
        foreach ($this->policies->policy->iterateItems() as $uuid => $row) {
            $zone = strtolower((string)$row->zone);
            if ($zone !== '') {
                $byZone[$zone][] = [$uuid, $row];
            }
        }
        foreach ($byZone as $rows) {
            foreach (count($rows) > 1 ? $rows : [] as $i => list($uuid, $row)) {
                if ($validateFullModel ? $i > 0 : ($row->zone->isFieldChanged() || $row->enabled->isFieldChanged())) {
                    $messages->appendMessage(new Message(gettext('This zone has a policy already.'),
                        'policies.policy.' . $uuid . '.zone'));
                }
            }
        }
        foreach ($this->policies->policy->iterateItems() as $uuid => $row) {
            $at = 'policies.policy.' . $uuid . '.';
            if ($validateFullModel || $row->destinations->isFieldChanged()) {
                $entries = array_values(array_filter(array_map('trim', explode(',', (string)$row->destinations)), 'strlen'));
                $checked = Rules::destinations($entries, $known['aliases'], $known['interfaces'], $known['own']);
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
