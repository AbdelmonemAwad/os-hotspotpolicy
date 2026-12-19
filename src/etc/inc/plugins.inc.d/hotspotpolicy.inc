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
 *
 * Each captive portal zone's policy, registered at every filter reload (settled point nq1) - never among
 * the owner's rules in Firewall: Rules, so turning the plugin off or removing it leaves nothing behind
 * there, as the portal's own rules (captiveportal.inc) and os-blocklists' are registered. Which rules, in
 * which order and why, is library OPNsense\HotspotPolicy\Rules: for each zone with a policy, at priority
 * 1000 - after the portal's own rules and before every rule of the owner's - the destinations its
 * logged-in clients may reach past this firewall, at their limits per client, handed to Suricata where
 * the policy asks for inspection and Intrusion Detection is on in Divert mode, and a block of the rest.
 * The firewall itself and the zone's own segment are never decided by a policy: what the zone's clients
 * send to the firewall's addresses, and to their segment's multicast, broadcast and link-local ones, stays
 * with the rules that decide it without the plugin.
 *
 * Registered only while the plugin is on. The pipes the rules name are the ones Apply wrote into the
 * Traffic Shaper's model (scripts/hotspotpolicy/apply.php): a pipe that is not there, or switched off, is
 * left out of its rule, never named in it.
 *
 * A rule this hook cannot register must not stop the ruleset from loading (os-xgs-npu issue 969): the
 * hook runs inside filter_configure_sync(), and at boot an error escaping it leaves the machine at a
 * single-user prompt. So anything that goes wrong is said in the system log and the reload goes on. The
 * settings are read out of $config, by element name, as os-quota's hook reads its own; nothing here
 * logs while things are as they should be - it runs at every reload.
 */

/* selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json */

/*
 * Whether the self-check (scripts/hotspotpolicy/selfcheck.py) switched a part of the plugin off: its record names
 * the part under "off". HOTSPOTPOLICY_SELFCHECK_RECORD, where defined, is the record read instead - '' none: the
 * self-check's own dry run defines it so, to look at what the hook registers with nothing switched off. What
 * the hook catches it keeps in $GLOBALS['hotspotpolicy_selfcheck_error'], for that dry run to fail on.
 */
function hotspotpolicy_selfcheck_off($part)
{
    $path = defined('HOTSPOTPOLICY_SELFCHECK_RECORD') ? HOTSPOTPOLICY_SELFCHECK_RECORD : '/var/db/os-hotspotpolicy/selfcheck.json';
    if ($path === '' || !is_readable($path)) {
        return false;
    }
    $record = json_decode((string)@file_get_contents($path), true);
    return is_array($record) && is_array($record['off'] ?? null) && is_array($record['off'][$part] ?? null);
}

/* selfcheck: end */

function hotspotpolicy_firewall($fw)
{
    global $config;

    try {
        // the library goes with the plugin: a hook left behind by a removal that did not finish must not be
        // what stops a reload
        if (!class_exists('OPNsense\HotspotPolicy\Rules')) {
            return $fw;
        }
        $in = \OPNsense\HotspotPolicy\Rules::read($config);
        /* the self-check (scripts/hotspotpolicy/selfcheck.py) switched the policies off: no rule, until a check
           passes */
        if (!$in['enabled'] || hotspotpolicy_selfcheck_off('policy')) {
            return $fw;
        }
        // every rule is built before the first is registered, so one that cannot be built leaves none; a
        // registerFilterRule() that refused one after others went in would leave those (a FilterRule fails
        // at its first rule, if at all)
        foreach (\OPNsense\HotspotPolicy\Rules::build($in)['rules'] as $rule) {
            $fw->registerFilterRule($rule[0], $rule[1]);
        }
    } catch (\Throwable $e) {
        $GLOBALS['hotspotpolicy_selfcheck_error'] = $e->getMessage();
        syslog(LOG_ERR, 'hotspotpolicy: the zone policies were left out: ' . $e->getMessage());
    }

    return $fw;
}
