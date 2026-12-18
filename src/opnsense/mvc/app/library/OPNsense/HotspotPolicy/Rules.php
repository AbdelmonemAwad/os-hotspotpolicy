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

/**
 * Each captive portal zone's policy as the pf rules plugins.inc.d/hotspotpolicy.inc registers, and the
 * pipes Apply keeps for its limits in the Traffic Shaper's model. Everything is read out of config.xml as
 * OPNsense hands it over as an array - the hook's global $config, Config::toArray() in the scripts - by
 * element name, and handed back as arrays: the hook, scripts/hotspotpolicy/apply.php and status.php and
 * the tests share this one reading. Nothing here writes or runs anything.
 *
 * THE RULES of a zone, registered at priority 1000 (settled point nq3): after the portal's own - DNS to
 * the firewall and the portal's pages at 1 and 2, its block of every client not logged in at 6 - and
 * before every rule of the owner's, which start at 200000 (FilterRuleField::getPriority()). They name the
 * portal's table of the zone's logged-in clients, <__captiveportal_zone_N>, as the source (nq2), on each of
 * the zone's interfaces, inbound, in this order:
 *
 *   match in on IF from <zone> to ! (self) tag hsp_N_past       everything past this firewall
 *   for each allowed destination D, its mark -
 *     match in on IF from <zone> to D tag hsp_N_x               D's, tagged again
 *   match in on IF from <zone> to { 224.0.0.0/4, 255.255.255.255, (IF's device:broadcast),
 *       169.254.0.0/16, ff00::/8, fe80::/10 } tag hsp_N_local  the zone's own segment, never past it
 *   for each D and each of its families, its pass -
 *     pass in quick on IF inet|inet6 from <zone> to ! (self) tagged hsp_N_x keep state
 *         [the zone's pipes] [divert-to 8000, inet] [tag "T"]    D's traffic past this firewall
 *   block in quick on IF from <zone> to ! (self) tagged hsp_N_past   every other destination past it
 *   for each family with an upload limit -
 *     match out inet|inet6 received-on IF tagged "T" dnpipe UP         its upload, on its way out
 *
 * "any" as the destination is one pass per family for hsp_N_past, and no block.
 *
 * THE FIREWALL ITSELF AND ITS SEGMENT ARE NEVER DECIDED BY A POLICY. A pass to D at priority 1000 would come
 * before the owner's own rules for every address D holds, this firewall's among them where D is a network
 * around one of its interfaces or an alias that lists one - its web GUI, its SSH - which the owner's rules
 * may close to the zone's clients (os-quota's review, 2026-11-20: passes before the owner's rules opened
 * what his rules closed). So D is not a pass's destination: the mark tags what goes to D and lets
 * evaluation go on, the pass takes only what is tagged and goes past the firewall. The same holds for what
 * a client sends to its own segment's multicast, broadcast and link-local addresses: none of them is the
 * firewall's own unicast address, which is all `(self)` holds, yet they are what the firewall's own
 * services receive on the zone's port - an mDNS repeater, a UDP broadcast relay, miniupnpd's SSDP, an IGMP
 * proxy - so the local mark tags them after every other mark, and no quick rule of the plugin's takes them,
 * whatever network or alias listed holds them. What goes to the firewall itself or to its segment falls
 * through to the rules that decided it before the policy - the owner's, core's - as cut.py leaves those
 * connections alone. Nothing is told apart by a negated list: pf reads `to ! { a, b }` as a rule for each
 * negated entry, which together match everything.
 *
 * The marks are `match` rules (os-trafficpriority registers its own the same way): pf applies a match
 * rule's tag and goes on to the next rule, a packet carries one tag, the one the last matching rule set,
 * and a later rule's `tagged` reads it (pf.c). A match rule decides nothing, so it is never quick and never
 * logs: a packet no later rule decides meets core's default deny, logged as it is. Each carries no reply-to
 * (`disablereplyto`), which pf does not take on a match rule.
 *
 * THE LIMITS (nq5): per client, as two pipes per family in the Traffic Shaper's model - the download's
 * masked by the destination, the upload's by the source, each address a queue of its own; IPv4 and IPv6
 * apart, as 26.7's template writes one mask a pipe (`mask dst-ip /32` or `mask dst-ip6 /128`). The
 * download pipe is on the pass, `dnpipe (0, down)`: pipe 0, none, for what the client sends, the rule's
 * direction, and the second for the replies (FreeBSD's pf_pdesc_to_dnflow()) - written so, as FilterRule
 * writes no dnpipe without shaper1. The upload pipe is NOT on the pass: a packet piped inbound comes back
 * from dummynet past pf's outbound check, so the state of its way out - made by core's "let out anything"
 * rule on the far interface - never sees the upload's data, and pf drops the far end's acknowledgements of
 * it as not matching that state ("BAD state", state-mismatch): an upload stopped after its first 130 kB,
 * on the XGS 136 between two hosts behind it, with no hardware in the path (2026-11-22). So the upload is
 * piped on its way out, by a match rule per zone interface and family that decides nothing -
 * `match out inet received-on IF tagged "T" dnpipe up` - whose pipe the state of the way out takes
 * whichever rule passes it; matched by the interface the packet came in on and the plugin's tag, not by
 * the client's address, which outbound NAT has changed by then. Without a tag set, the interface alone.
 * A pass with a pipe sets the plugin's tag (nq4a), which the owner names in XGS: Settings, Never
 * offloaded by a rule's tag, so that os-xgs-npu keeps those connections with the host: phase 0 measured a
 * connection in hardware leaving its pipes behind (3.6 Gbit/s up and 4.0 Gbit/s down through 10 and
 * 20 Mbit/s pipes on an XGS 3300, 2026-11-20). A pipe that is not there or switched off is left out of the
 * rule, never named: FilterRule disables a rule whose shaper it cannot find, and a pass gone would block
 * its destination.
 *
 * INSPECTION (settled point nq8a, phase 2): a policy that asks for it hands its passes to Suricata in its
 * Divert (IPS) mode - `divert-to 8000`, the one divert target OPNsense offers (core's scripts/filter/
 * list_divert_sockets.php), where Suricata listens in that mode (the IDS template's rc.conf.d) - so each zone
 * is inspected or not on its own, the Intrusion Detection's one list of interfaces is never changed and
 * Suricata is never restarted for it. Only while Intrusion Detection is on in Divert mode: pf drops what it
 * diverts while divert(4) is not loaded (pf.c, "divert(4) is not loaded") and divert(4) drops what reaches a
 * port nobody listens on, so a divert-to with Suricata in another mode would close the zone. Suricata stopped
 * while in Divert mode drops it too - an IPS fails closed, as OPNsense's own divert rules do; the page says
 * so. pf sends the packet to Suricata first and to the rule's pipes when Suricata gives it back (pf_test():
 * the divert returns before pf_dummynet(), the packet looped back is passed by its state and then piped), so
 * the two go together on one pass. IPv4 alone: FreeBSD's pf_test() diverts on its IPv4 path and Suricata's
 * divert capture reads an IPv4 divert socket, and divert-to on an IPv6 pass is not measured, so an inspected
 * policy's IPv6 passes are as without inspection and the page says IPv6 is not inspected. Intrusion
 * Detection's own Apply does not reload the filter, so a zone keeps the rules it had until something does:
 * the status reads that from pf and the page says it. An inspected pass sets the tag as a pass with a pipe
 * does: on an XGS appliance Suricata sees only how a connection the coprocessor takes over starts (phase 0's A5 on an XGS
 * 3300, 2026-11-20: its last alert in a connection's first 10 seconds, less than a tenth of its bytes), and
 * the tag named in XGS: Settings keeps the connection with the host.
 *
 * LABELS. Each pass is labelled hsp-N-<12 hex> from its zone, destination, family, pipes, tag and inspection,
 * so a connection made under one that has changed or gone carries a label no rule has any more: scripts/
 * hotspotpolicy/cut.py cuts those at Apply (nq9) - a destination taken off the list, a limit set, changed
 * from one pipe to another or taken off, another tag, inspection turned on or off. pf decides that too when
 * a connection opens: its state keeps the rule it was made by, divert-to with it, so only the cut puts an
 * open connection under the new rule. A mark is hsp-N-to-<12 hex>, the other two hsp-N-past and
 * hsp-N-local, the block hsp-N-block, an upload's match on the way out hsp-N-up.
 *
 * A zone gets nothing while the plugin is off, its policy is off, the zone is off or not there, or has
 * "Disable firewall rules" set (nq10): then the portal registers none of its own either, and the plugin's
 * would stand alone.
 */
class Rules
{
    const PRIORITY = 1000;
    const REF = 'ui/hotspotpolicy';
    const ORIGIN = 'HotspotPolicy';
    const DESCRIPTION = 'Hotspot Policy: ';
    const DESTINATIONS_MAX = 50;
    // a limit, in kbit/s: 0.1 Mbit/s to 4000 Mbit/s - dummynet's bandwidth is 32 bits of bit/s (4.29 Gbit/s),
    // the Traffic Shaper's model refuses more
    const KBIT_MIN = 100;
    const KBIT_MAX = 4000000;
    // a pass's label, and what cut.py takes for one of the plugin's
    const PASS_LABEL = '/^hsp-[0-9]{1,2}-[0-9a-f]{12}$/';
    // the four pipes a policy can have: [its mask, its direction, its family]
    const SLOTS = [
        'down4' => ['dst-ip', 'down', 'inet'],
        'down6' => ['dst-ip6', 'down', 'inet6'],
        'up4' => ['src-ip', 'up', 'inet'],
        'up6' => ['src-ip6', 'up', 'inet6'],
    ];
    // the fields of a Traffic Shaper pipe in OPNsense 26.7 (TrafficShaper.xml), all a hand edit can change:
    // a field a later release adds is left out, so its default does not make every pipe look edited
    const PIPE_FIELDS = ['number', 'enabled', 'bandwidth', 'bandwidthMetric', 'queue', 'mask', 'buckets',
        'scheduler', 'codel_enable', 'codel_target', 'codel_interval', 'codel_ecn_enable', 'pie_enable',
        'fqcodel_quantum', 'fqcodel_limit', 'fqcodel_flows', 'origin', 'delay', 'description'];
    // the pf tag a pass with a pipe sets: a letter first, then what XGS: Settings' tag takes (flow_tag); a
    // name pf holds as it is, written quoted (build())
    const TAG = '/^[A-Za-z][A-Za-z0-9_.-]{0,62}$/';
    // a zone's own segment, which is never past this firewall: multicast, the limited broadcast, link-local;
    // and, per interface, its device's broadcast (pf's (device:broadcast)) - as pf.conf(5)'s own example of
    // what is not to be routed, and as cut.py's past_this_firewall() leaves out
    const LOCAL = ['224.0.0.0/4', '255.255.255.255', '169.254.0.0/16', 'ff00::/8', 'fe80::/10'];
    // where Suricata listens in its Divert (IPS) mode, and the one divert target OPNsense lists
    const DIVERT_PORT = '8000';

    /* --- config.xml, as an array ------------------------------------------------------------------- */

    /**
     * The rows of a repeated element: Config::toArray() gives one row as the row itself, several as a list,
     * none as an empty string.
     */
    public static function rows($node)
    {
        if (!is_array($node) || $node === []) {
            return [];
        }
        return array_key_first($node) === 0 ? array_values(array_filter($node, 'is_array')) : [$node];
    }

    private static function text($row, $key, $default = '')
    {
        $value = is_array($row) ? ($row[$key] ?? null) : null;
        return is_string($value) ? trim($value) : $default;
    }

    private static function uuid($row)
    {
        $uuid = $row['@attributes']['uuid'] ?? '';
        return is_string($uuid) ? $uuid : '';
    }

    private static function path($config, array $keys)
    {
        foreach ($keys as $key) {
            if (!is_array($config) || !isset($config[$key])) {
                return null;
            }
            $config = $config[$key];
        }
        return $config;
    }

    /**
     * What a policy's record of its pipes says: [slot => ['uuid' => ..., 'hash' => ...]]. The record is
     * "slot=uuid:hash" entries joined by commas, written by apply.php alone.
     */
    public static function record($text)
    {
        $out = [];
        foreach (explode(',', (string)$text) as $entry) {
            if (preg_match('/^(down4|down6|up4|up6)=([0-9a-fA-F-]{36}):([0-9a-f]{16})$/', trim($entry), $m)) {
                $out[$m[1]] = ['uuid' => strtolower($m[2]), 'hash' => $m[3]];
            }
        }
        ksort($out);
        return $out;
    }

    public static function recordText(array $record)
    {
        ksort($record);
        $out = [];
        foreach ($record as $slot => $pipe) {
            $out[] = $slot . '=' . $pipe['uuid'] . ':' . $pipe['hash'];
        }
        return implode(',', $out);
    }

    /**
     * Everything the rules and the pipes depend on, out of config.xml as an array.
     */
    public static function read($config)
    {
        $general = self::path($config, ['OPNsense', 'HotspotPolicy', 'general']);
        $in = [
            'enabled' => self::text($general, 'enabled', '0') === '1',
            'tag' => self::text($general, 'tag'),
            'policies' => [],
            'zones' => [],
            'aliases' => [],
            'interfaces' => [],
            'devices' => [],
            'own' => [],
            'pipes' => [],
            'references' => [],
            // as the portal logs its own: the default pass and block rules' logging settings
            'log_pass' => !isset($config['syslog']['nologdefaultpass']),
            'log_block' => !isset($config['syslog']['nologdefaultblock']),
            // Intrusion Detection as its model holds it (IDS.xml's defaults: off, pcap), for inspection
            'ids' => [
                'enabled' => self::text(self::path($config, ['OPNsense', 'IDS', 'general']), 'enabled', '0') === '1',
                'mode' => self::text(self::path($config, ['OPNsense', 'IDS', 'general']), 'mode', 'pcap'),
            ],
        ];
        foreach (self::rows(self::path($config, ['OPNsense', 'HotspotPolicy', 'policies', 'policy'])) as $row) {
            $in['policies'][] = [
                'uuid' => self::uuid($row),
                'enabled' => self::text($row, 'enabled', '1') === '1',
                'zone' => strtolower(self::text($row, 'zone')),
                'destinations' => array_values(array_filter(array_map('trim', explode(',', self::text($row, 'destinations'))),
                    'strlen')),
                'download' => self::text($row, 'download'),
                'upload' => self::text($row, 'upload'),
                'description' => self::text($row, 'description'),
                'inspect' => self::text($row, 'inspect', '0') === '1',
                'pipes' => self::record(self::text($row, 'pipes')),
            ];
        }
        foreach (self::rows(self::path($config, ['OPNsense', 'captiveportal', 'zones', 'zone'])) as $row) {
            $in['zones'][strtolower(self::uuid($row))] = [
                // CaptivePortal.xml's defaults: enabled 1, disableRules 0
                'enabled' => self::text($row, 'enabled', '1') === '1',
                'zoneid' => ctype_digit(self::text($row, 'zoneid')) ? (int)self::text($row, 'zoneid') : null,
                'interfaces' => array_values(array_filter(array_map('trim', explode(',', self::text($row, 'interfaces'))),
                    'strlen')),
                'rules' => self::text($row, 'disableRules', '0') !== '1',
                'description' => self::text($row, 'description'),
            ];
        }
        foreach (self::rows(self::path($config, ['OPNsense', 'Firewall', 'Alias', 'aliases', 'alias'])) as $row) {
            if (self::text($row, 'name') !== '') {
                $in['aliases'][self::text($row, 'name')] = self::text($row, 'type');
            }
        }
        $interfaces = self::path($config, ['interfaces']);
        foreach (is_array($interfaces) ? $interfaces : [] as $name => $row) {
            if (is_string($name) && preg_match('/^[a-z0-9_]+$/', $name)) {
                $in['interfaces'][$name] = true;
                // its device, for pf's (device:broadcast): a name pf takes, at most IFNAMSIZ - 1 characters
                $device = self::text($row, 'if');
                if (preg_match('/^[A-Za-z][A-Za-z0-9_.]{0,14}$/', $device)) {
                    $in['devices'][$name] = $device;
                }
                // its own addresses where config.xml gives them (not dhcp, track6...), as lanip is refused
                foreach (['ipaddr', 'ipaddrv6'] as $field) {
                    self::own($in, self::text($row, $field));
                }
            }
        }
        foreach (self::rows(self::path($config, ['virtualip', 'vip'])) as $row) {
            self::own($in, self::text($row, 'subnet'));
        }
        foreach (self::rows(self::path($config, ['OPNsense', 'TrafficShaper', 'pipes', 'pipe'])) as $row) {
            $pipe = ['uuid' => strtolower(self::uuid($row))];
            foreach (self::PIPE_FIELDS as $field) {
                $pipe[$field] = self::text($row, $field);
            }
            $in['pipes'][$pipe['uuid']] = $pipe;
        }
        // what else names a pipe, so Apply never takes out one the owner's own rules use: a rule's shapers
        // (Firewall: Rules), a Traffic Shaper rule's target and a queue's pipe
        foreach (self::rows(self::path($config, ['OPNsense', 'Firewall', 'Filter', 'rules', 'rule'])) as $row) {
            foreach (['shaper1', 'shaper2'] as $field) {
                self::refer($in, self::text($row, $field), 'a rule of Firewall: Rules');
            }
        }
        foreach (self::rows(self::path($config, ['OPNsense', 'TrafficShaper', 'rules', 'rule'])) as $row) {
            self::refer($in, self::text($row, 'target'), 'a rule of Firewall: Shaper');
        }
        foreach (self::rows(self::path($config, ['OPNsense', 'TrafficShaper', 'queues', 'queue'])) as $row) {
            self::refer($in, self::text($row, 'pipe'), 'a queue of Firewall: Shaper');
        }
        return $in;
    }

    private static function own(array &$in, $address)
    {
        $address = self::address($address);
        if ($address !== null && !in_array($address, $in['own'], true)) {
            $in['own'][] = $address;
        }
    }

    /**
     * An address as one form of it, so 2001:DB8::1 and 2001:db8:0::1 are the same; null for none.
     */
    private static function address($text)
    {
        $packed = filter_var($text, FILTER_VALIDATE_IP) !== false ? @inet_pton($text) : false;
        return $packed === false ? null : inet_ntop($packed);
    }

    private static function refer(array &$in, $uuid, $what)
    {
        $uuid = strtolower($uuid);
        if ($uuid !== '' && !in_array($what, $in['references'][$uuid] ?? [], true)) {
            $in['references'][$uuid][] = $what;
        }
    }

    /* --- a policy's fields ----------------------------------------------------------------------------- */

    /**
     * A limit as kbit/s: null for none (empty), false for one that is not a limit. Mbit/s as typed, with up
     * to three decimals: 0.5 is 500 kbit/s.
     */
    public static function kbit($text)
    {
        $text = trim((string)$text);
        if ($text === '') {
            return null;
        }
        if (!preg_match('/^(0|[1-9][0-9]{0,3})(\.([0-9]{1,3}))?$/', $text, $m)) {
            return false;
        }
        $kbit = (int)$m[1] * 1000 + (int)str_pad($m[3] ?? '', 3, '0');
        return $kbit >= self::KBIT_MIN && $kbit <= self::KBIT_MAX ? $kbit : false;
    }

    /**
     * What a destination entry is: ['kind' => any|host|net|interface|alias, 'to' => what a rule's 'to' takes,
     * 'families' => [...]], or ['error' => why not] - self (the firewall itself: its own word, an interface's
     * address of it, or one of $own, the addresses config.xml gives it), zero (a /0 network: any is that, past
     * this firewall), port (a port alias), unknown.
     */
    public static function destination($entry, array $aliases, array $interfaces, array $own = [])
    {
        $entry = trim((string)$entry);
        if ($entry === 'any') {
            return ['kind' => 'any', 'to' => '(self)', 'families' => ['inet', 'inet6']];
        }
        if ($entry === '(self)' || $entry === 'self' ||
            (substr($entry, -2) === 'ip' && isset($interfaces[substr($entry, 0, -2)]))) {
            return ['error' => 'self'];
        }
        if (isset($interfaces[$entry])) {
            return ['kind' => 'interface', 'to' => $entry, 'families' => ['inet', 'inet6']];
        }
        if (filter_var($entry, FILTER_VALIDATE_IP) !== false) {
            if (in_array(self::address($entry), $own, true)) {
                return ['error' => 'self'];
            }
            return ['kind' => 'host', 'to' => $entry, 'families' => [strpos($entry, ':') === false ? 'inet' : 'inet6']];
        }
        $parts = explode('/', $entry);
        if (count($parts) === 2 && filter_var($parts[0], FILTER_VALIDATE_IP) !== false && ctype_digit($parts[1]) &&
            strlen($parts[1]) <= 3) {
            $six = strpos($parts[0], ':') !== false;
            $bits = (int)$parts[1];
            if ($bits > ($six ? 128 : 32)) {
                return ['error' => 'unknown'];
            }
            if ($bits === 0) {
                return ['error' => 'zero'];
            }
            return ['kind' => 'net', 'to' => $entry, 'families' => [$six ? 'inet6' : 'inet']];
        }
        if (isset($aliases[$entry])) {
            if ($aliases[$entry] === 'port') {
                return ['error' => 'port'];
            }
            return ['kind' => 'alias', 'to' => $entry, 'families' => ['inet', 'inet6']];
        }
        return ['error' => 'unknown'];
    }

    /**
     * What a policy's destinations say, as a whole: [destinations => [entry => destination()], errors =>
     * [entry => why], list => why the list is wrong as a whole or null] - empty (none), alone (any beside
     * another), many (past DESTINATIONS_MAX), twice (one entry two times).
     */
    public static function destinations(array $entries, array $aliases, array $interfaces, array $own = [])
    {
        $out = ['destinations' => [], 'errors' => [], 'list' => null];
        if (!$entries) {
            $out['list'] = 'empty';
        } elseif (count($entries) > self::DESTINATIONS_MAX) {
            $out['list'] = 'many';
        } elseif (in_array('any', $entries, true) && count($entries) > 1) {
            $out['list'] = 'alone';
        } elseif (count(array_unique($entries)) !== count($entries)) {
            $out['list'] = 'twice';
        }
        foreach ($entries as $entry) {
            $found = self::destination($entry, $aliases, $interfaces, $own);
            if (isset($found['error'])) {
                $out['errors'][$entry] = $found['error'];
            } else {
                $out['destinations'][$entry] = $found;
            }
        }
        return $out;
    }

    /* --- the pipes ------------------------------------------------------------------------------------- */

    /**
     * A pipe's fingerprint: its 26.7 fields as config.xml holds them. The record keeps the one the plugin
     * wrote; another one now is a hand edit (nq7).
     */
    public static function pipeHash(array $pipe)
    {
        $fields = [];
        foreach (self::PIPE_FIELDS as $field) {
            $fields[$field] = (string)($pipe[$field] ?? '');
        }
        return substr(hash('sha256', json_encode($fields)), 0, 16);
    }

    /**
     * The bandwidth and metric a pipe is given for a limit: whole Mbit/s as Mbit, else kbit.
     */
    public static function bandwidth($kbit)
    {
        return $kbit % 1000 === 0 ? [(string)intdiv($kbit, 1000), 'Mbit'] : [(string)$kbit, 'Kbit'];
    }

    public static function zoneName(array $zone)
    {
        return $zone['description'] !== '' ? $zone['description'] : 'zone ' . $zone['zoneid'];
    }

    /**
     * The fields the plugin writes into a pipe for a slot of a policy - all but its number, which a new pipe
     * takes from the Traffic Shaper's newPipeNumber() and an existing one keeps.
     */
    public static function pipeFields($slot, $kbit, array $zone)
    {
        list($bandwidth, $metric) = self::bandwidth($kbit);
        $mask = self::SLOTS[$slot][0];
        $what = (self::SLOTS[$slot][1] === 'down' ? 'download' : 'upload') . ' per client (' .
            (self::SLOTS[$slot][2] === 'inet' ? 'IPv4' : 'IPv6') . ')';
        $name = self::zoneName($zone);
        $room = 255 - strlen(self::DESCRIPTION) - strlen(', ' . $what);
        if (strlen($name) > $room) {
            $name = rtrim(substr($name, 0, $room - 3)) . '...';
        }
        return [
            'enabled' => '1',
            'bandwidth' => $bandwidth,
            'bandwidthMetric' => $metric,
            'mask' => $mask,
            'origin' => self::ORIGIN,
            'description' => self::DESCRIPTION . $name . ', ' . $what,
        ];
    }

    /**
     * Whether a zone takes the policy's rules, and if not why: null, or missing, off, no_rules.
     */
    public static function zoneProblem($zone)
    {
        if ($zone === null || $zone['zoneid'] === null) {
            return 'missing';
        }
        if (!$zone['enabled']) {
            return 'off';
        }
        if (!$zone['rules']) {
            return 'no_rules';
        }
        return null;
    }

    /**
     * Whether a policy's passes can be handed to Suricata now, and if not why: null, or ids_off (Intrusion
     * Detection is off), ids_mode (it is on in another mode than Divert). The plugin never changes either.
     */
    public static function inspection(array $in)
    {
        if (!$in['ids']['enabled']) {
            return 'ids_off';
        }
        return $in['ids']['mode'] === 'divert' ? null : 'ids_mode';
    }

    /**
     * The slots a policy wants pipes for: each limit set, both families. None while the plugin, the policy
     * or its zone is off.
     */
    public static function wanted(array $in, array $policy, array $taken = [])
    {
        if (!$in['enabled'] || !$policy['enabled'] || isset($taken[$policy['zone']])) {
            return [];
        }
        if (self::zoneProblem($in['zones'][$policy['zone']] ?? null) !== null) {
            return [];
        }
        $out = [];
        foreach (self::SLOTS as $slot => $meta) {
            $kbit = self::kbit($meta[1] === 'down' ? $policy['download'] : $policy['upload']);
            if (is_int($kbit)) {
                $out[$slot] = $kbit;
            }
        }
        return $out;
    }

    /**
     * A recorded pipe that can be named in a rule: there, and switched on. [uuid, number] or null.
     */
    private static function usablePipe(array $in, array $policy, $slot)
    {
        $uuid = $policy['pipes'][$slot]['uuid'] ?? null;
        $pipe = $uuid !== null ? ($in['pipes'][$uuid] ?? null) : null;
        if ($pipe === null || $pipe['enabled'] !== '1' || !ctype_digit($pipe['number']) || (int)$pipe['number'] < 1 ||
            (int)$pipe['number'] > 65535) {
            return null;
        }
        return [$uuid, (int)$pipe['number']];
    }

    /**
     * What Apply does to the pipes: [create => [[policy uuid, slot, fields, why]], update => [[policy uuid,
     * slot, pipe uuid, fields]], keep => [[policy uuid, slot, pipe uuid, same|by_hand]], delete => [pipe uuid
     * => why], left => [pipe uuid => [what uses it]]].
     *
     * A pipe the plugin wrote and nobody changed since (its fingerprint the recorded one) is written again
     * when the policy says otherwise now. One changed by hand is kept as it is and named on the page (nq7),
     * until the owner asks for it back ($reclaim, the policies' uuids): then it goes and a new one is made, as
     * the plugin makes it. A pipe of the plugin's - its origin, or a policy's record - that no policy uses
     * now is taken out, unless something else names it - one of the owner's rules or queues, or its origin
     * changed by hand: that one is left where it is, the owner's now. A pipe changed by hand that its policy
     * does not use now - the policy, its zone or the plugin off, its limit cleared - is not taken out either:
     * it stays as he made it, in its policy's record ($out['hold']) and named, until he takes it back or
     * deletes it (nq7: not written over until the owner asks). Only the plugin's removal ($removal) takes
     * every pipe of its own (nq11b).
     */
    public static function plan(array $in, array $reclaim = [], $removal = false)
    {
        $out = ['create' => [], 'update' => [], 'keep' => [], 'delete' => [], 'left' => [], 'hold' => []];
        $used = [];
        $recorded = [];
        $taken = [];
        foreach ($in['policies'] as $policy) {
            $wanted = self::wanted($in, $policy, $taken);
            if ($in['enabled'] && $policy['enabled'] && $policy['zone'] !== '') {
                $taken[$policy['zone']] = true;
            }
            $zone = $in['zones'][$policy['zone']] ?? null;
            foreach ($policy['pipes'] as $entry) {
                $recorded[$entry['uuid']] = true;
            }
            foreach ($wanted as $slot => $kbit) {
                $fields = self::pipeFields($slot, $kbit, $zone);
                $entry = $policy['pipes'][$slot] ?? null;
                $pipe = $entry !== null ? ($in['pipes'][$entry['uuid']] ?? null) : null;
                if ($pipe === null) {
                    $out['create'][] = [$policy['uuid'], $slot, $fields, $entry === null ? 'new' : 'gone'];
                } elseif (self::pipeHash($pipe) !== $entry['hash']) {
                    if (in_array($policy['uuid'], $reclaim, true)) {
                        $out['create'][] = [$policy['uuid'], $slot, $fields, 'reclaimed'];
                    } else {
                        $used[$entry['uuid']] = true;
                        $out['keep'][] = [$policy['uuid'], $slot, $entry['uuid'], 'by_hand'];
                    }
                } elseif (array_intersect_key($pipe, $fields) != $fields) {
                    $used[$entry['uuid']] = true;
                    $out['update'][] = [$policy['uuid'], $slot, $entry['uuid'], $fields];
                } else {
                    $used[$entry['uuid']] = true;
                    $out['keep'][] = [$policy['uuid'], $slot, $entry['uuid'], 'same'];
                }
            }
            foreach ($policy['pipes'] as $slot => $entry) {
                $pipe = $in['pipes'][$entry['uuid']] ?? null;
                // one whose origin was changed is the owner's: left, and out of the record (below)
                if (isset($wanted[$slot]) || $removal || $pipe === null || self::pipeHash($pipe) === $entry['hash'] ||
                    $pipe['origin'] !== self::ORIGIN || in_array($policy['uuid'], $reclaim, true) ||
                    isset($used[$entry['uuid']])) {
                    continue;
                }
                $used[$entry['uuid']] = true;
                $out['hold'][] = [$policy['uuid'], $slot, $entry['uuid']];
                $out['left'][$entry['uuid']] = ['changed by hand, its policy does not use it now'];
            }
        }
        foreach ($in['pipes'] as $uuid => $pipe) {
            if (isset($used[$uuid]) || ($pipe['origin'] !== self::ORIGIN && !isset($recorded[$uuid]))) {
                continue;
            }
            if ($pipe['origin'] !== self::ORIGIN) {
                $out['left'][$uuid] = ['its origin changed by hand'];
            } elseif (!empty($in['references'][$uuid])) {
                $out['left'][$uuid] = $in['references'][$uuid];
            } else {
                $out['delete'][$uuid] = isset($recorded[$uuid]) ? 'not needed' : 'no policy';
            }
        }
        return $out;
    }

    /* --- the rules ------------------------------------------------------------------------------------- */

    public static function label($zoneid, $what)
    {
        return 'hsp-' . $zoneid . '-' . substr(sha1($what), 0, 12);
    }

    /**
     * A mark: a match rule that tags what a zone's clients send to $to (negated when $not) and decides
     * nothing - never quick, never logged, no reply-to.
     */
    private static function mark($interface, $table, $to, $not, $tag, $label, $descr)
    {
        $conf = [
            'type' => 'match',
            'interface' => $interface,
            'direction' => 'in',
            'quick' => false,
            'from' => $table,
            'to' => $to,
            'tag' => $tag,
            'disablereplyto' => true,
            'label' => $label,
            'descr' => $descr,
            'log' => false,
            '#ref' => self::REF,
        ];
        if ($not) {
            $conf['to_not'] = true;
        }
        return $conf;
    }

    /**
     * Every rule the hook registers, in order, as [priority, conf]; and what each policy came to:
     * [rules => [...], policies => [uuid => [state, zoneid, labels, skipped, pipes, destinations, inspect]],
     * labels => [zoneid => [pass labels]]]. A policy's state: in_force; or plugin_off, off, zone_missing,
     * zone_off, zone_no_rules, zone_taken (another policy has the zone), empty (none of its destinations can be
     * named). Its inspect: null when it does not ask for inspection or is not in force; on, its IPv4 passes
     * handed to Suricata; or why they are not yet, inspection()'s ids_off or ids_mode.
     */
    public static function build(array $in)
    {
        $out = ['rules' => [], 'policies' => [], 'labels' => []];
        $taken = [];
        $tag = preg_match(self::TAG, $in['tag']) ? $in['tag'] : '';
        foreach ($in['policies'] as $policy) {
            $zone = $in['zones'][$policy['zone']] ?? null;
            $state = [
                'state' => 'in_force', 'zoneid' => $zone['zoneid'] ?? null, 'labels' => [], 'skipped' => [],
                'pipes' => [], 'destinations' => $policy['destinations'], 'inspect' => null,
            ];
            if (!$in['enabled']) {
                $state['state'] = 'plugin_off';
            } elseif (!$policy['enabled']) {
                $state['state'] = 'off';
            } elseif (isset($taken[$policy['zone']])) {
                $state['state'] = 'zone_taken';
            } elseif (($problem = self::zoneProblem($zone)) !== null) {
                $state['state'] = 'zone_' . $problem;
            }
            if ($in['enabled'] && $policy['enabled'] && $policy['zone'] !== '') {
                $taken[$policy['zone']] = true;
            }
            if ($state['state'] !== 'in_force') {
                $out['policies'][$policy['uuid']] = $state;
                continue;
            }
            $zoneid = $zone['zoneid'];
            $table = '<__captiveportal_zone_' . $zoneid . '>';
            $name = self::zoneName($zone);
            $checked = self::destinations($policy['destinations'], $in['aliases'], $in['interfaces'], $in['own']);
            $state['skipped'] = $checked['errors'];
            $dests = $checked['list'] === 'alone' ? ['any' => self::destination('any', [], [])] : $checked['destinations'];
            if (!$dests) {
                $state['state'] = 'empty';
            }
            // the pipes of each family: [up, down], each [uuid, number] or null
            $pipes = [];
            foreach (['inet' => '4', 'inet6' => '6'] as $family => $digit) {
                $up = is_int(self::kbit($policy['upload'])) ? self::usablePipe($in, $policy, 'up' . $digit) : null;
                $down = is_int(self::kbit($policy['download'])) ? self::usablePipe($in, $policy, 'down' . $digit) : null;
                $pipes[$family] = [$up, $down];
                foreach (['up' . $digit => $up, 'down' . $digit => $down] as $slot => $pipe) {
                    if ($pipe !== null) {
                        $state['pipes'][$slot] = $pipe[1];
                    }
                }
            }
            $inspect = false;
            if ($policy['inspect']) {
                $waits = self::inspection($in);
                $state['inspect'] = $waits ?? 'on';
                $inspect = $waits === null;
            }
            $any = isset($dests['any']);
            $past = 'hsp_' . $zoneid . '_past';
            foreach ($zone['interfaces'] as $interface) {
                $families = [];
                $out['rules'][] = [self::PRIORITY, self::mark($interface, $table, '(self)', true, $past,
                    'hsp-' . $zoneid . '-past', self::DESCRIPTION . $name . ', past this firewall')];
                // each destination's mark; "any" takes what is past this firewall as it is
                $marks = [];
                foreach ($dests as $entry => $dest) {
                    if ($any) {
                        $marks[$entry] = $past;
                        continue;
                    }
                    $hash = substr(sha1('mark|' . $entry), 0, 12);
                    $marks[$entry] = 'hsp_' . $zoneid . '_' . $hash;
                    $out['rules'][] = [self::PRIORITY, self::mark($interface, $table, $dest['to'], false, $marks[$entry],
                        'hsp-' . $zoneid . '-to-' . $hash, self::DESCRIPTION . $name . ', ' . $entry . ' marked as allowed')];
                }
                // the zone's own segment last, so a listed network or alias that holds it does not take it
                $local = self::LOCAL;
                if (isset($in['devices'][$interface])) {
                    array_splice($local, 2, 0, ['(' . $in['devices'][$interface] . ':broadcast)']);
                }
                $out['rules'][] = [self::PRIORITY, self::mark($interface, $table, implode(',', $local), false,
                    'hsp_' . $zoneid . '_local', 'hsp-' . $zoneid . '-local', self::DESCRIPTION . $name .
                    ', its own segment\'s multicast, broadcast and link-local addresses: left to the rules after these')];
                foreach ($dests as $entry => $dest) {
                    $mark = $marks[$entry];
                    foreach ($dest['families'] as $family) {
                        list($up, $down) = $pipes[$family];
                        $conf = [
                            'type' => 'pass',
                            'interface' => $interface,
                            'direction' => 'in',
                            'quick' => true,
                            'ipprotocol' => $family,
                            'from' => $table,
                            'to' => '(self)',
                            'to_not' => true,
                            'statetype' => 'keep',
                            'tagged' => $mark,
                        ];
                        // the download on the pass; the upload on its way out, below (THE LIMITS)
                        if ($down !== null) {
                            $conf['dn'] = sprintf('dnpipe (0, %d)', $down[1]);
                        }
                        // IPv4 only: pf_test() diverts on its IPv4 path and Suricata's divert capture opens an
                        // IPv4 divert socket, and divert-to on an IPv6 pass is not measured - it could pass
                        // uninspected or close the zone's IPv6 - so IPv6 passes as without inspection, and the
                        // page says so
                        $diverted = $inspect && $family === 'inet';
                        if ($diverted) {
                            $conf['divert-to'] = self::DIVERT_PORT;
                        }
                        $families[$family] = true;
                        $piped = $up !== null || $down !== null;
                        // kept with the host where the tag is named: a pipe, and Suricata, see nothing of a
                        // connection once the coprocessor carries it
                        $held = $piped || $diverted;
                        if ($held && $tag !== '') {
                            // quoted: FilterRule writes it as given, and pfctl lexes a bare word that is one
                            // of its keywords - limit, queue, state, label, max, prio... - as that keyword,
                            // which would refuse the whole ruleset; quoted, it is a name whatever it says
                            $conf['tag'] = '"' . $tag . '"';
                        }
                        // an upload pipe adds "out": a connection made while the upload was piped inbound is cut;
                        // inspection added last, and only where asked, so a pass without it keeps the label it had
                        // before inspection was there
                        $label = self::label($zoneid, implode('|', ['pass', $entry, $family, $up[1] ?? 0, $down[1] ?? 0,
                            $held ? $tag : '']) . ($up !== null ? '|out' : '') . ($diverted ? '|inspect' : ''));
                        $conf['label'] = $label;
                        $conf['descr'] = self::DESCRIPTION . $name . ' to ' . $entry .
                            ($family === 'inet' ? ' (IPv4)' : ' (IPv6)') . ($piped ? ', limited per client' : '') .
                            ($diverted ? ', inspected' : '');
                        $conf['log'] = $in['log_pass'];
                        $conf['#ref'] = self::REF;
                        $out['rules'][] = [self::PRIORITY, $conf];
                        if (!in_array($label, $state['labels'], true)) {
                            $state['labels'][] = $label;
                        }
                    }
                }
                if (!$any) {
                    $out['rules'][] = [self::PRIORITY, [
                        'type' => 'block',
                        'interface' => $interface,
                        'direction' => 'in',
                        'quick' => true,
                        'from' => $table,
                        'to' => '(self)',
                        'to_not' => true,
                        'tagged' => $past,
                        'disablereplyto' => true,
                        'label' => 'hsp-' . $zoneid . '-block',
                        'descr' => self::DESCRIPTION . $name . ', every other destination past this firewall',
                        'log' => $in['log_block'],
                        '#ref' => self::REF,
                    ]];
                }
                // each family's upload pipe, on the way out of what came in on this interface (THE LIMITS)
                foreach (array_keys($families) as $family) {
                    $up = $pipes[$family][0];
                    if ($up === null) {
                        continue;
                    }
                    $conf = [
                        'type' => 'match',
                        'interface' => '',
                        'direction' => 'out',
                        'quick' => false,
                        'ipprotocol' => $family,
                        'received-on' => $interface,
                        'dn' => sprintf('dnpipe %d', $up[1]),
                        'disablereplyto' => true,
                        'label' => 'hsp-' . $zoneid . '-up',
                        'descr' => self::DESCRIPTION . $name . ', uploads ' . ($family === 'inet' ? '(IPv4)' : '(IPv6)') .
                            ' limited per client on their way out',
                        'log' => false,
                        '#ref' => self::REF,
                    ];
                    if ($tag !== '') {
                        $conf['tagged'] = '"' . $tag . '"';
                    }
                    $out['rules'][] = [self::PRIORITY, $conf];
                }
            }
            $out['labels'][$zoneid] = $state['labels'];
            $out['policies'][$policy['uuid']] = $state;
        }
        return $out;
    }
}
