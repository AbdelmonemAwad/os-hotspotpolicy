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
 * library OPNsense\HotspotPolicy\Rules, which the firewall hook, apply.php and status.php share: config.xml
 * read as OPNsense hands it over (Config::toArray()), a policy's fields, the pipes Apply plans, and the rules
 * the hook registers - with nothing of OPNsense around it, as it needs none.
 *
 * What is checked: one row or many or none read alike; the record of a policy's pipes; the zones, aliases,
 * interfaces, pipes and what names a pipe, as read; a limit in Mbit/s with its bounds; each kind of
 * destination and each refusal - the firewall itself, a /0 network, a port alias, a name that is none - and
 * a list's own faults; a pipe's fingerprint and fields; every way Apply plans the pipes - new, the same, a
 * limit changed, edited by hand and kept, taken back, gone and made again, not needed, the owner's by a
 * reference or by its origin, a policy gone, the plugin off; and the rules - none while off; marks first,
 * match rules that decide nothing: everything past the firewall, each destination, the zone's own segment
 * (multicast, broadcast - its device's too - and link-local) last; then a pass per destination and family for
 * its mark, "any" a pass per family for what is still marked past the firewall; then the block of the rest
 * past it; every pass and block for a mark alone; each pass's pipes as
 * shaper1 and shaper2 or as dnpipe (0, down), the tag only on a pass with a pipe, a pipe off or gone left out,
 * the labels and what changes them, a zone off, gone, without its rules or taken by another policy, a policy
 * whose destinations are all gone closed, the portal's logging settings followed, priority 1000 everywhere;
 * and inspection (phase 2): Intrusion Detection read as its model holds it, each pass of an inspected policy
 * handed to divert-to 8000 only while it is on in Divert mode - waiting, and why, otherwise, the rules as they
 * were - the tag on an inspected pass with or without a pipe, the labels changed by inspection alone, no mark
 * and no block diverted, nothing for a policy not in force.
 *
 *   php tools/test-rules.php
 */

require dirname(__DIR__) . '/src/opnsense/mvc/app/library/OPNsense/HotspotPolicy/Rules.php';

use OPNsense\HotspotPolicy\Rules;

$failed = 0;
$checks = 0;

function check($ok, $what)
{
    global $failed, $checks;
    $checks++;
    if (!$ok) {
        $failed++;
        echo "FAIL $what\n";
    } else {
        echo "ok   $what\n";
    }
}

function same($got, $want, $what)
{
    $ok = $got === $want;
    check($ok, $what . ($ok ? '' : ' - got ' . json_encode($got) . ', want ' . json_encode($want)));
}

const Z1 = '11111111-1111-4111-8111-111111111111';
const Z2 = '22222222-2222-4222-8222-222222222222';
const P1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const P2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const D4 = 'd4d4d4d4-d4d4-4d4d-8d4d-d4d4d4d4d4d4';
const D6 = 'd6d6d6d6-d6d6-4d6d-8d6d-d6d6d6d6d6d6';
const U4 = 'e4e4e4e4-e4e4-4e4e-8e4e-e4e4e4e4e4e4';
const U6 = 'e6e6e6e6-e6e6-4e6e-8e6e-e6e6e6e6e6e6';
const OWN = 'ffffffff-ffff-4fff-8fff-ffffffffffff';

function pipe($uuid, $number, $mask, $bandwidth, $metric, $origin = 'HotspotPolicy', $enabled = '1', $extra = [])
{
    $row = ['@attributes' => ['uuid' => $uuid], 'number' => (string)$number, 'enabled' => $enabled,
        'bandwidth' => $bandwidth, 'bandwidthMetric' => $metric, 'queue' => '', 'mask' => $mask, 'buckets' => '',
        'scheduler' => '', 'codel_enable' => '0', 'codel_target' => '', 'codel_interval' => '', 'codel_ecn_enable' => '0',
        'pie_enable' => '0', 'fqcodel_quantum' => '', 'fqcodel_limit' => '', 'fqcodel_flows' => '', 'origin' => $origin,
        'delay' => '', 'description' => 'Hotspot Policy: Guests, ' . ($mask[0] === 'd' ? 'download' : 'upload') .
        ' per client (' . (substr($mask, -1) === '6' ? 'IPv6' : 'IPv4') . ')'];
    return array_merge($row, $extra);
}

function hashed(array $row)
{
    $fields = $row;
    unset($fields['@attributes']);
    return Rules::pipeHash($fields);
}

/* a config.xml as Config::toArray() gives it: two zones, two aliases, three interfaces, four pipes */
function config(array $change = [])
{
    $pipes = [pipe(D4, 10000, 'dst-ip', '20', 'Mbit'), pipe(D6, 10001, 'dst-ip6', '20', 'Mbit'),
        pipe(U4, 10002, 'src-ip', '5', 'Mbit'), pipe(U6, 10003, 'src-ip6', '5', 'Mbit')];
    $record = 'down4=' . D4 . ':' . hashed($pipes[0]) . ',down6=' . D6 . ':' . hashed($pipes[1]) . ',up4=' . U4 . ':' .
        hashed($pipes[2]) . ',up6=' . U6 . ':' . hashed($pipes[3]);
    $config = [
        'interfaces' => ['lan' => ['if' => 'igb1', 'ipaddr' => '192.0.2.1', 'ipaddrv6' => '2001:db8::1'],
            'opt1' => ['if' => 'igb2', 'ipaddr' => 'dhcp', 'ipaddrv6' => 'track6'], 'opt2' => ['if' => 'igb3']],
        'virtualip' => ['vip' => ['mode' => 'ipalias', 'interface' => 'lan', 'subnet' => '192.0.2.10', 'subnet_bits' => '25']],
        'syslog' => [],
        'OPNsense' => [
            'HotspotPolicy' => [
                'general' => ['enabled' => '1', 'tag' => 'hotspot_limit'],
                'policies' => ['policy' => [
                    '@attributes' => ['uuid' => P1], 'enabled' => '1', 'zone' => Z1,
                    'destinations' => '198.51.100.0/24,servers,lan', 'download' => '20', 'upload' => '5',
                    'description' => 'guests', 'pipes' => $record,
                ]],
            ],
            'captiveportal' => ['zones' => ['zone' => [
                ['@attributes' => ['uuid' => Z1], 'enabled' => '1', 'zoneid' => '0', 'interfaces' => 'opt1,opt2',
                    'disableRules' => '0', 'description' => 'Guests'],
                ['@attributes' => ['uuid' => Z2], 'enabled' => '1', 'zoneid' => '3', 'interfaces' => 'opt2',
                    'disableRules' => '0', 'description' => 'Lobby'],
            ]]],
            'Firewall' => [
                'Alias' => ['aliases' => ['alias' => [
                    ['@attributes' => ['uuid' => 'x1'], 'name' => 'servers', 'type' => 'network'],
                    ['@attributes' => ['uuid' => 'x2'], 'name' => 'webports', 'type' => 'port'],
                ]]],
                'Filter' => ['rules' => ['rule' => ['@attributes' => ['uuid' => 'r1'], 'shaper1' => OWN, 'shaper2' => '']]],
            ],
            'TrafficShaper' => ['pipes' => ['pipe' => $pipes], 'queues' => '', 'rules' => ''],
        ],
    ];
    return array_replace_recursive($config, $change);
}

function rules_of(array $built, $type = null, $interface = null)
{
    return array_values(array_filter($built['rules'], function ($r) use ($type, $interface) {
        return ($type === null || $r[1]['type'] === $type) && ($interface === null || $r[1]['interface'] === $interface);
    }));
}

/* --- reading ----------------------------------------------------------------------------------------- */

same(Rules::rows(''), [], 'rows: none, as an empty element reads');
same(Rules::rows(['a' => '1']), [['a' => '1']], 'rows: one, as the row itself');
same(Rules::rows([['a' => '1'], ['a' => '2']]), [['a' => '1'], ['a' => '2']], 'rows: a list');
same(Rules::rows([['a' => '1'], 'stray']), [['a' => '1']], 'rows: a list keeps its rows only');

$record = Rules::record('up4=' . U4 . ':0123456789abcdef,down4=' . strtoupper(D4) . ':fedcba9876543210,bad,up9=' . U6 .
    ':0123456789abcdef');
same($record, ['down4' => ['uuid' => D4, 'hash' => 'fedcba9876543210'], 'up4' => ['uuid' => U4, 'hash' => '0123456789abcdef']],
    'the record: each slot\'s pipe and fingerprint, in slot order, its uuid lower case; what is no entry left out');
same(Rules::recordText($record), 'down4=' . D4 . ':fedcba9876543210,up4=' . U4 . ':0123456789abcdef', 'the record: written back');
same(Rules::record(''), [], 'the record: empty');

$in = Rules::read(config());
same([$in['enabled'], $in['tag'], count($in['policies']), $in['policies'][0]['uuid'], $in['policies'][0]['destinations'],
    array_keys($in['policies'][0]['pipes'])],
    [true, 'hotspot_limit', 1, P1, ['198.51.100.0/24', 'servers', 'lan'], ['down4', 'down6', 'up4', 'up6']],
    'read: the plugin\'s settings and its one policy, with its destinations and its pipes\' record');
same($in['zones'][Z1], ['enabled' => true, 'zoneid' => 0, 'interfaces' => ['opt1', 'opt2'], 'rules' => true,
    'description' => 'Guests'], 'read: a zone, by its uuid');
same([$in['aliases'], array_keys($in['interfaces'])], [['servers' => 'network', 'webports' => 'port'], ['lan', 'opt1', 'opt2']],
    'read: the aliases by name and kind, the interfaces by name');
same([count($in['pipes']), $in['pipes'][D4]['number'], $in['pipes'][D4]['mask']], [4, '10000', 'dst-ip'], 'read: the pipes');
same($in['references'], [OWN => ['a rule of Firewall: Rules']], 'read: a pipe named by one of the owner\'s rules');
same([$in['log_pass'], $in['log_block']], [true, true], 'read: the default rules logged unless the owner turned it off');
$quiet = Rules::read(config(['syslog' => ['nologdefaultpass' => '1', 'nologdefaultblock' => '1']]));
same([$quiet['log_pass'], $quiet['log_block']], [false, false], 'read: the default rules not logged, as the owner set it');
$none = Rules::read(['OPNsense' => []]);
same([$none['enabled'], $none['policies'], $none['zones'], $none['pipes']], [false, [], [], []],
    'read: nothing of the plugin, the portal or the shaper - off, and empty');
$defaults = Rules::read(['OPNsense' => ['captiveportal' => ['zones' => ['zone' => ['@attributes' => ['uuid' => Z1],
    'zoneid' => '1', 'interfaces' => 'lan', 'description' => 'x']]]]]);
same([$defaults['zones'][Z1]['enabled'], $defaults['zones'][Z1]['rules']], [true, true],
    'read: a zone\'s enabled and rules as CaptivePortal.xml\'s defaults when the element is not there');

/* --- a policy's fields ------------------------------------------------------------------------------- */

same(array_map([Rules::class, 'kbit'], ['', '10', '0.5', '0.1', '4000', '12.25', '0.125']),
    [null, 10000, 500, 100, 4000000, 12250, 125], 'a limit: Mbit/s, with up to three decimals, as kbit/s; empty is none');
same(array_map([Rules::class, 'kbit'], ['0', '0.05', '4000.001', '4001', '01', '1.2345', 'abc', '-1', '1e3', ' 5 x']),
    array_fill(0, 10, false), 'a limit refused: below 0.1 or past 4000 Mbit/s, a leading zero, four decimals, not a number');

$aliases = ['servers' => 'network', 'webports' => 'port', 'macs' => 'mac'];
$ifs = ['lan' => true, 'opt1' => true];
$kinds = [];
foreach (['any', '198.51.100.7', '2001:db8::7', '198.51.100.0/24', '2001:db8:1::/48', 'lan', 'servers', 'macs'] as $entry) {
    $found = Rules::destination($entry, $aliases, $ifs);
    $kinds[] = $found['kind'] . ':' . $found['to'] . ':' . implode('+', $found['families']);
}
same($kinds, ['any:(self):inet+inet6', 'host:198.51.100.7:inet', 'host:2001:db8::7:inet6', 'net:198.51.100.0/24:inet',
    'net:2001:db8:1::/48:inet6', 'interface:lan:inet+inet6', 'alias:servers:inet+inet6', 'alias:macs:inet+inet6'],
    'destinations: any, an address, a network, an interface\'s network, an alias - each its families');
$errors = [];
foreach (['(self)', 'self', 'lanip', 'opt1ip', '0.0.0.0/0', '::/0', '198.51.100.0/33', '2001:db8::/129', 'webports',
    'nosuch', '198.51.100.0/2a', 'wanip'] as $entry) {
    $errors[] = Rules::destination($entry, $aliases, $ifs)['error'] ?? 'none';
}
same($errors, ['self', 'self', 'self', 'self', 'zero', 'zero', 'unknown', 'unknown', 'port', 'unknown', 'unknown', 'unknown'],
    'destinations refused: the firewall itself or an interface\'s address of it, a /0 network, a mask too long, a port '
    . 'alias, a name that is no alias or interface (wan not assigned here)');
same(Rules::destinations([], $aliases, $ifs)['list'], 'empty', 'a list: none');
same(Rules::destinations(['any', 'lan'], $aliases, $ifs)['list'], 'alone', 'a list: any beside another');
same(Rules::destinations(['lan', 'lan'], $aliases, $ifs)['list'], 'twice', 'a list: one entry twice');
same(Rules::destinations(array_map(function ($i) { return '198.51.100.' . $i; }, range(1, 51)), $aliases, $ifs)['list'], 'many',
    'a list: more than 50');
same($in['own'], ['192.0.2.1', '2001:db8::1', '192.0.2.10'],
    'read: the firewall\'s own addresses config.xml gives - an interface\'s, a virtual IP - not dhcp or track6');
same(array_map(function ($entry) use ($aliases, $ifs, $in) {
    return Rules::destination($entry, $aliases, $ifs, $in['own'])['error'] ?? 'none';
}, ['192.0.2.1', '2001:DB8:0::1', '192.0.2.10', '192.0.2.11', '2001:db8::2']), ['self', 'self', 'self', 'none', 'none'],
    'destinations refused: the firewall\'s own address typed, an interface\'s or a virtual IP, however IPv6 is written');
$typed = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => [
    'destinations' => '198.51.100.0/24,192.0.2.1']]]]])));
same($typed['policies'][P1]['skipped'], ['192.0.2.1' => 'self'], 'the rules: the firewall\'s own address typed left out, and said');
$mixed = Rules::destinations(['lan', 'nosuch', 'lanip'], $aliases, $ifs);
same([$mixed['list'], array_keys($mixed['destinations']), $mixed['errors']], [null, ['lan'], ['nosuch' => 'unknown', 'lanip' => 'self']],
    'a list: each entry judged on its own');

/* --- the pipes --------------------------------------------------------------------------------------- */

$p = pipe(D4, 10000, 'dst-ip', '20', 'Mbit');
unset($p['@attributes']);
$q = $p;
$q['delay'] = '20';
$r = $p;
$r['added_by_a_later_release'] = 'x';
$s = array_reverse($p, true);
same([Rules::pipeHash($p) === Rules::pipeHash($s), Rules::pipeHash($p) === Rules::pipeHash($q),
    Rules::pipeHash($p) === Rules::pipeHash($r), strlen(Rules::pipeHash($p))], [true, false, true, 16],
    'a pipe\'s fingerprint: the same whatever the order of its fields; another when a field of 26.7\'s changes; a field it '
    . 'does not know left out');
same([Rules::bandwidth(20000), Rules::bandwidth(500), Rules::bandwidth(12250), Rules::bandwidth(4000000)],
    [['20', 'Mbit'], ['500', 'Kbit'], ['12250', 'Kbit'], ['4000', 'Mbit']], 'a pipe\'s bandwidth: whole Mbit/s as Mbit, else kbit/s');
$fields = Rules::pipeFields('up6', 500, ['description' => 'Guests', 'zoneid' => 0]);
same($fields, ['enabled' => '1', 'bandwidth' => '500', 'bandwidthMetric' => 'Kbit', 'mask' => 'src-ip6', 'origin' => 'HotspotPolicy',
    'description' => 'Hotspot Policy: Guests, upload per client (IPv6)'], 'a pipe\'s fields: per client by its mask, the plugin\'s by its origin');
$long = Rules::pipeFields('down4', 1000, ['description' => str_repeat('x', 400), 'zoneid' => 2]);
same([strlen($long['description']) <= 255, str_ends_with($long['description'], 'xxx..., download per client (IPv4)')], [true, true],
    'a pipe\'s description: a long zone name cut, so the description fits its 255 characters');
same(Rules::pipeFields('down4', 1000, ['description' => '', 'zoneid' => 2])['description'],
    'Hotspot Policy: zone 2, download per client (IPv4)', 'a pipe\'s description: a zone without a description by its number');

$plan = Rules::plan(Rules::read(config()));
same([count($plan['create']), count($plan['update']), count($plan['delete']), count($plan['left']),
    array_map(function ($k) { return $k[3]; }, $plan['keep'])], [0, 0, 0, 0, ['same', 'same', 'same', 'same']],
    'Apply\'s plan: the pipes as recorded and as the policy says - nothing to do');
$plan = Rules::plan(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['download' => '50']]]]])));
same(array_map(function ($u) { return [$u[1], $u[2], $u[3]['bandwidth'], $u[3]['bandwidthMetric']]; }, $plan['update']),
    [['down4', D4, '50', 'Mbit'], ['down6', D6, '50', 'Mbit']], 'Apply\'s plan: a limit changed - its two pipes written again');
$edited = config();
$edited['OPNsense']['TrafficShaper']['pipes']['pipe'][2]['delay'] = '30';
$plan = Rules::plan(Rules::read($edited));
same([array_values(array_filter(array_map(function ($k) { return $k[3] === 'by_hand' ? $k[1] : null; }, $plan['keep']))),
    $plan['create'], $plan['delete']], [['up4'], [], []], 'Apply\'s plan: a pipe edited by hand kept as it is, not written over');
$plan = Rules::plan(Rules::read($edited), [P1]);
same([array_map(function ($c) { return [$c[1], $c[3]]; }, $plan['create']), $plan['delete']],
    [[['up4', 'reclaimed']], [U4 => 'not needed']], 'Apply\'s plan: taken back - a new pipe made, the edited one taken out');
$idle = $edited;
$idle['OPNsense']['HotspotPolicy']['policies']['policy']['enabled'] = '0';
$plan = Rules::plan(Rules::read($idle));
same([$plan['hold'], $plan['left'], array_keys($plan['delete'])], [[[P1, 'up4', U4]],
    [U4 => ['changed by hand, its policy does not use it now']], [D4, D6, U6]],
    'Apply\'s plan: a pipe changed by hand whose policy is off - kept as it is in its record, named, not taken out; the '
    . 'others taken out');
$plan = Rules::plan(Rules::read($idle), [P1]);
same([$plan['hold'], array_keys($plan['delete'])], [[], [D4, D6, U4, U6]],
    'Apply\'s plan: taken back while its policy is off - taken out, as the policy says');
$plan = Rules::plan(Rules::read($idle), [], true);
same([$plan['hold'], array_keys($plan['delete'])], [[], [D4, D6, U4, U6]],
    'Apply\'s plan: the plugin\'s removal - every pipe of its own taken out, the one changed by hand among them');
$plan = Rules::plan(Rules::read(array_replace_recursive($edited, ['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => [
    'upload' => '']]]]])));
same([$plan['hold'], array_keys($plan['delete'])], [[[P1, 'up4', U4]], [U6]],
    'Apply\'s plan: the limit of a pipe changed by hand cleared - that pipe kept, its other family\'s taken out');
$referenced = $edited;
$referenced['OPNsense']['Firewall']['Filter']['rules']['rule']['shaper1'] = U4;
$plan = Rules::plan(Rules::read($referenced), [P1]);
same([count($plan['create']), $plan['delete'], $plan['left']], [1, [], [U4 => ['a rule of Firewall: Rules']]],
    'Apply\'s plan: taken back while one of the owner\'s rules names the edited pipe - left there, his, and a new one made');
$gone = config();
unset($gone['OPNsense']['TrafficShaper']['pipes']['pipe'][0]);
$gone['OPNsense']['TrafficShaper']['pipes']['pipe'] = array_values($gone['OPNsense']['TrafficShaper']['pipes']['pipe']);
$plan = Rules::plan(Rules::read($gone));
same(array_map(function ($c) { return [$c[1], $c[3], $c[2]['mask']]; }, $plan['create']), [['down4', 'gone', 'dst-ip']],
    'Apply\'s plan: a recorded pipe taken out by hand made again');
$plan = Rules::plan(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['upload' => '']]]]])));
same([$plan['delete'], count($plan['keep'])], [[U4 => 'not needed', U6 => 'not needed'], 2],
    'Apply\'s plan: the upload limit cleared - its two pipes taken out');
$plan = Rules::plan(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['general' => ['enabled' => '0']]]])));
same([count($plan['delete']), $plan['create'], $plan['keep']], [4, [], []], 'Apply\'s plan: the plugin off - every pipe of its taken out');
$plan = Rules::plan(Rules::read(config(['OPNsense' => ['captiveportal' => ['zones' => ['zone' => [['enabled' => '0']]]]]])));
same(count($plan['delete']), 4, 'Apply\'s plan: the zone off - its policy\'s pipes taken out');
$orphan = config();
$orphan['OPNsense']['TrafficShaper']['pipes']['pipe'][] = pipe('99999999-9999-4999-8999-999999999999', 10010, 'dst-ip', '1', 'Mbit');
$orphan['OPNsense']['TrafficShaper']['pipes']['pipe'][] = pipe(OWN, 10011, 'dst-ip', '1', 'Mbit', 'TrafficShaper');
$plan = Rules::plan(Rules::read($orphan));
same($plan['delete'], ['99999999-9999-4999-8999-999999999999' => 'no policy'],
    'Apply\'s plan: a pipe of the plugin\'s origin no policy records (its policy deleted) taken out; the owner\'s own never');
$origin = config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['upload' => '']]]]]);
$origin['OPNsense']['TrafficShaper']['pipes']['pipe'][3]['origin'] = 'TrafficShaper';
$plan = Rules::plan(Rules::read($origin));
same([$plan['delete'], $plan['left']], [[U4 => 'not needed'], [U6 => ['its origin changed by hand']]],
    'Apply\'s plan: a recorded pipe whose origin was changed by hand is left there, not taken out');
$new = config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['pipes' => '', 'upload' => '']]]]]);
$new['OPNsense']['TrafficShaper']['pipes'] = '';
$plan = Rules::plan(Rules::read($new));
same(array_map(function ($c) { return [$c[0], $c[1], $c[2]['bandwidth'], $c[3]]; }, $plan['create']),
    [[P1, 'down4', '20', 'new'], [P1, 'down6', '20', 'new']], 'Apply\'s plan: a download limit alone - two pipes made, IPv4 and IPv6');
$two = config();
$two['OPNsense']['HotspotPolicy']['policies']['policy'] = [$two['OPNsense']['HotspotPolicy']['policies']['policy'],
    ['@attributes' => ['uuid' => P2], 'enabled' => '1', 'zone' => Z1, 'destinations' => 'any', 'download' => '1', 'upload' => '',
        'description' => '', 'pipes' => '']];
$plan = Rules::plan(Rules::read($two));
same($plan['create'], [], 'Apply\'s plan: a second policy for a zone that has one - no pipe for it');

/* --- the rules --------------------------------------------------------------------------------------- */

$built = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['general' => ['enabled' => '0']]]])));
same([$built['rules'], $built['policies'][P1]['state']], [[], 'plugin_off'], 'the rules: none while the plugin is off');

$built = Rules::build(Rules::read(config()));
same(array_unique(array_map(function ($r) { return $r[0]; }, $built['rules'])), [1000], 'the rules: every one at priority 1000');
same(array_unique(array_map(function ($r) { return $r[1]['#ref']; }, $built['rules'])), ['ui/hotspotpolicy'],
    'the rules: every one links to the plugin\'s page');
$opt1 = rules_of($built, null, 'opt1');
$mark = function ($entry) {
    return 'hsp_0_' . substr(sha1('mark|' . $entry), 0, 12);
};
$segment = '224.0.0.0/4,255.255.255.255,(igb2:broadcast),169.254.0.0/16,ff00::/8,fe80::/10';
same(array_map(function ($r) { return [$r[1]['type'], $r[1]['quick'], $r[1]['to'], $r[1]['to_not'] ?? false,
    $r[1]['ipprotocol'] ?? '', $r[1]['tagged'] ?? '', $r[1]['tag'] ?? '']; }, $opt1), [
    ['match', false, '(self)', true, '', '', 'hsp_0_past'],
    ['match', false, '198.51.100.0/24', false, '', '', $mark('198.51.100.0/24')],
    ['match', false, 'servers', false, '', '', $mark('servers')],
    ['match', false, 'lan', false, '', '', $mark('lan')],
    ['match', false, $segment, false, '', '', 'hsp_0_local'],
    ['pass', true, '(self)', true, 'inet', $mark('198.51.100.0/24'), '"hotspot_limit"'],
    ['pass', true, '(self)', true, 'inet', $mark('servers'), '"hotspot_limit"'],
    ['pass', true, '(self)', true, 'inet6', $mark('servers'), '"hotspot_limit"'],
    ['pass', true, '(self)', true, 'inet', $mark('lan'), '"hotspot_limit"'],
    ['pass', true, '(self)', true, 'inet6', $mark('lan'), '"hotspot_limit"'],
    ['block', true, '(self)', true, '', 'hsp_0_past', ''],
], 'the rules of a list, on each of the zone\'s interfaces: everything past the firewall marked, each destination '
    . 'marked again, the zone\'s own segment marked last; then each destination\'s passes past the firewall for its mark, '
    . 'IPv4 for an IPv4 network and both for an alias or an interface\'s network; then the block of what is still marked '
    . 'past it');
$opt2 = rules_of($built, null, 'opt2');
same([count($opt2), $opt2[4][1]['to']], [11, '224.0.0.0/4,255.255.255.255,(igb3:broadcast),169.254.0.0/16,ff00::/8,fe80::/10'],
    'the rules: the same on the zone\'s second interface, its own device\'s broadcast in its segment');
same(array_values(array_filter(array_map(function ($r) { return $r[1]['type'] === 'match' && ($r[1]['quick'] !== false ||
    $r[1]['log'] !== false || empty($r[1]['disablereplyto'])) ? $r[1]['label'] : null; }, $built['rules']))), [],
    'every mark a match rule that decides nothing: never quick, never logged, no reply-to');
same(array_values(array_filter(array_map(function ($r) { return $r[1]['type'] !== 'match' && empty($r[1]['tagged']) ?
    $r[1]['label'] : null; }, $built['rules']))), [], 'every pass and block takes only what a mark tagged');
$noif = config();
unset($noif['interfaces']['opt2']['if']);
same(rules_of(Rules::build(Rules::read($noif)), null, 'opt2')[4][1]['to'], implode(',', Rules::LOCAL),
    'an interface whose device config.xml does not name: its segment without the device\'s broadcast');
same(array_values(array_unique(array_map(function ($r) { return $r[1]['from'] ?? 'none'; }, array_filter($built['rules'],
    function ($r) { return $r[1]['direction'] === 'in'; })))), ['<__captiveportal_zone_0>'],
    'the rules: from the portal\'s table of the zone\'s logged-in clients, every one inbound');
$outs = array_values(array_filter($built['rules'], function ($r) { return $r[1]['direction'] === 'out'; }));
same(array_map(function ($r) { return [$r[1]['type'], $r[1]['interface'], $r[1]['quick'], $r[1]['received-on'],
    $r[1]['ipprotocol'], $r[1]['dn'], $r[1]['tagged'], $r[1]['log'], $r[1]['disablereplyto'], $r[1]['label'],
    isset($r[1]['from'])]; }, $outs), [
    ['match', '', false, 'opt1', 'inet', 'dnpipe 10002', '"hotspot_limit"', false, true, 'hsp-0-up', false],
    ['match', '', false, 'opt1', 'inet6', 'dnpipe 10003', '"hotspot_limit"', false, true, 'hsp-0-up', false],
    ['match', '', false, 'opt2', 'inet', 'dnpipe 10002', '"hotspot_limit"', false, true, 'hsp-0-up', false],
    ['match', '', false, 'opt2', 'inet6', 'dnpipe 10003', '"hotspot_limit"', false, true, 'hsp-0-up', false],
], 'the upload pipes on the way out: a match rule per zone interface and family that decides nothing, floating, '
    . 'taking what came in on that interface and carries the plugin\'s tag - never the client\'s address, which outbound '
    . 'NAT has changed by then');
same(array_values(array_filter(array_map(function ($r) { return $r[1]['type'] === 'pass' && (empty($r[1]['to_not']) ||
    $r[1]['to'] !== '(self)') ? $r[1]['label'] : null; }, $built['rules']))), [],
    'the rules: no pass names a destination - each goes past the firewall, so the firewall itself is never opened by one');
$pass = $opt1[5][1];
same([isset($pass['shaper1']), isset($pass['shaper2']), $pass['dn'], $pass['tag'], $pass['statetype'], $pass['direction']],
    [false, false, 'dnpipe (0, 10000)', '"hotspot_limit"', 'keep', 'in'], 'a pass with both limits: the download pipe on it '
    . 'as dnpipe (0, down) - the upload is piped on its way out, never inbound -, the plugin\'s tag quoted, keep state, inbound');
same([isset($opt1[7][1]['shaper1']), $opt1[7][1]['dn']], [false, 'dnpipe (0, 10001)'], 'an IPv6 pass: the IPv6 download pipe');
same([$opt1[0][1]['log'], $opt1[5][1]['log'], $opt1[10][1]['log']], [false, true, true],
    'the passes and the block logged as the portal\'s rules are; a mark never');
$labels = $built['labels'][0];
same([count($labels), count(array_unique($labels)), count(array_filter($labels, function ($l) {
    return preg_match(Rules::PASS_LABEL, $l); }))], [5, 5, 5], 'the labels: one for each pass, each of the form cut.py takes');
same([$opt1[0][1]['label'], $opt1[1][1]['label'], $opt1[4][1]['label'], $opt1[10][1]['label']], ['hsp-0-past',
    'hsp-0-to-' . substr(sha1('mark|198.51.100.0/24'), 0, 12), 'hsp-0-local', 'hsp-0-block'],
    'the labels of the marks and of the block, none of the form cut.py takes for a pass');
same($built['policies'][P1]['state'] . '|' . json_encode($built['policies'][P1]['pipes']), 'in_force|' .
    json_encode(['up4' => 10002, 'down4' => 10000, 'up6' => 10003, 'down6' => 10001]), 'a policy in force, with the pipes it names');
$again = Rules::build(Rules::read(config()));
same($again['labels'], $built['labels'], 'the labels: the same for the same policy');

$down = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['upload' => '']]]]])));
$p = rules_of($down, 'pass', 'opt1')[0][1];
same([isset($p['shaper1']), isset($p['shaper2']), $p['dn'], $p['tag']], [false, false, 'dnpipe (0, 10000)', '"hotspot_limit"'],
    'a download limit alone: dnpipe (0, down), as FilterRule writes no dnpipe without shaper1');
same(count(array_intersect($down['labels'][0], $built['labels'][0])), 0, 'the labels change when a pass\'s pipes change');
$up = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['download' => '']]]]])));
$p = rules_of($up, 'pass', 'opt1')[0][1];
$upout = function ($b) { return array_values(array_map(function ($r) { return $r[1]['ipprotocol'] . ' ' . $r[1]['dn']; },
    array_filter($b['rules'], function ($r) { return $r[1]['direction'] === 'out' && $r[1]['received-on'] === 'opt1'; }))); };
same([isset($p['shaper1']), isset($p['shaper2']), isset($p['dn']), $p['tag'], $upout($up)], [false, false, false, '"hotspot_limit"',
    ['inet dnpipe 10002', 'inet6 dnpipe 10003']], 'an upload limit alone: no pipe on the pass, the tag on it, the upload pipe on the way out');
same($upout($down), [], 'a download limit alone: nothing on the way out');
$free = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['download' => '',
    'upload' => '']]]]])));
$p = rules_of($free, 'pass', 'opt1')[0][1];
same([isset($p['shaper1']), isset($p['dn']), isset($p['tag']), $p['tagged'] !== '', $upout($free)], [false, false, false, true, []],
    'no limit: no pipe and no tag - nothing to keep with the host -, nothing on the way out');
$off = config();
$off['OPNsense']['TrafficShaper']['pipes']['pipe'][0]['enabled'] = '0';
$b = Rules::build(Rules::read($off));
$p = rules_of($b, 'pass', 'opt1')[0][1];
same([isset($p['shaper1']), isset($p['dn']), $upout($b)[0]], [false, false, 'inet dnpipe 10002'],
    'a pipe switched off is left out of the rule, never named - the other one kept');
$b = Rules::build(Rules::read($gone));
$p = rules_of($b, 'pass', 'opt1')[0][1];
same([isset($p['shaper1']), isset($p['dn']), $upout($b)[0]], [false, false, 'inet dnpipe 10002'], 'a pipe gone is left out of the rule');
$b = Rules::build(Rules::read(config(['OPNsense' => ['TrafficShaper' => ['pipes' => ['pipe' => [2 => ['enabled' => '0']]]]]])));
same($upout($b), ['inet6 dnpipe 10003'], 'an upload pipe switched off: no match on the way out for its family, never named');
$untagged = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['general' => ['tag' => '']]]])));
same([isset(rules_of($untagged, 'pass', 'opt1')[0][1]['tag']), count(array_intersect($untagged['labels'][0], $built['labels'][0]))],
    [false, 0], 'no tag set: the passes carry none, and their labels change with it');
same(array_values(array_map(function ($r) { return array_key_exists('tagged', $r[1]); }, array_filter($untagged['rules'],
    function ($r) { return $r[1]['direction'] === 'out'; }))), [false, false, false, false],
    'no tag set: the uploads on their way out taken by the interface they came in on alone');
$badtag = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['general' => ['tag' => '1abc']]]])));
same(isset(rules_of($badtag, 'pass', 'opt1')[0][1]['tag']), false, 'a tag the model refuses (a digit first) is never written');
$words = ['limit', 'queue', 'state', 'label', 'max', 'prio', 'tag', 'any'];
same(array_map(function ($word) {
    return rules_of(Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['general' => ['tag' => $word]]]]))), 'pass',
        'opt1')[0][1]['tag'];
}, $words), array_map(function ($word) {
    return '"' . $word . '"';
}, $words), 'a tag that is one of pfctl\'s keywords (limit, queue, state, label, max, prio...) written quoted, so pfctl reads a name');
$quoted = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['general' => ['tag' => 'limit']]]])));
same($quoted['labels'][0] === Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['general' => ['tag' => 'limit']]]])))['labels'][0] &&
    count(array_intersect($quoted['labels'][0], $built['labels'][0])) === 0, true, 'another tag: other labels, the same for the same tag');

$any = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['destinations' => 'any']]]]])));
same(array_map(function ($r) { return [$r[1]['type'], $r[1]['interface'], $r[1]['ipprotocol'] ?? '', $r[1]['to_not'] ?? false,
    $r[1]['tag'] ?? '', $r[1]['tagged'] ?? '']; }, $any['rules']), [
    ['match', 'opt1', '', true, 'hsp_0_past', ''], ['match', 'opt1', '', false, 'hsp_0_local', ''],
    ['pass', 'opt1', 'inet', true, '"hotspot_limit"', 'hsp_0_past'], ['pass', 'opt1', 'inet6', true, '"hotspot_limit"', 'hsp_0_past'],
    ['match', '', 'inet', false, '', '"hotspot_limit"'], ['match', '', 'inet6', false, '', '"hotspot_limit"'],
    ['match', 'opt2', '', true, 'hsp_0_past', ''], ['match', 'opt2', '', false, 'hsp_0_local', ''],
    ['pass', 'opt2', 'inet', true, '"hotspot_limit"', 'hsp_0_past'], ['pass', 'opt2', 'inet6', true, '"hotspot_limit"', 'hsp_0_past'],
    ['match', '', 'inet', false, '', '"hotspot_limit"'], ['match', '', 'inet6', false, '', '"hotspot_limit"']],
    'any: what is past the firewall marked, the zone\'s own segment marked again, then a pass per family for what is '
    . 'still marked past it, with its pipes - no block -, and the uploads on their way out');
$wide = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => [
    'destinations' => 'any,lan']]]]])));
same(count($wide['rules']), 12, 'any beside another destination (refused at a save): read as any');

foreach ([
    ['zone_missing', ['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['zone' => '33333333-3333-4333-8333-333333333333']]]]]],
    ['zone_off', ['OPNsense' => ['captiveportal' => ['zones' => ['zone' => [['enabled' => '0']]]]]]],
    ['zone_no_rules', ['OPNsense' => ['captiveportal' => ['zones' => ['zone' => [['disableRules' => '1']]]]]]],
    ['off', ['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => ['enabled' => '0']]]]]],
] as $case) {
    $b = Rules::build(Rules::read(config($case[1])));
    same([$b['policies'][P1]['state'], $b['rules']], [$case[0], []], 'a policy not in force: ' . $case[0] . ', and no rule');
}
$b = Rules::build(Rules::read($two));
same([$b['policies'][P1]['state'], $b['policies'][P2]['state']], ['in_force', 'zone_taken'],
    'two policies for one zone: the first in force, the second not');
$closed = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => [
    'destinations' => 'nosuch,lanip']]]]])));
same([$closed['policies'][P1]['state'], $closed['policies'][P1]['skipped'], array_map(function ($r) { return [$r[1]['type'],
    $r[1]['label']]; }, $closed['rules'])], ['empty', ['nosuch' => 'unknown', 'lanip' => 'self'], [['match', 'hsp-0-past'],
    ['match', 'hsp-0-local'], ['block', 'hsp-0-block'], ['match', 'hsp-0-past'], ['match', 'hsp-0-local'], ['block', 'hsp-0-block']]],
    'a policy none of whose destinations can be named any more: closed - the block of what is past the firewall alone, and said');
$part = Rules::build(Rules::read(config(['OPNsense' => ['HotspotPolicy' => ['policies' => ['policy' => [
    'destinations' => 'servers,nosuch']]]]])));
same([$part['policies'][P1]['skipped'], count(rules_of($part, null, 'opt1'))], [['nosuch' => 'unknown'], 6],
    'a destination that can no longer be named left out, the others kept');
$lobby = config();
$lobby['OPNsense']['HotspotPolicy']['policies']['policy'] = [$lobby['OPNsense']['HotspotPolicy']['policies']['policy'],
    ['@attributes' => ['uuid' => P2], 'enabled' => '1', 'zone' => Z2, 'destinations' => '2001:db8:5::/64', 'download' => '',
        'upload' => '', 'description' => '', 'pipes' => '']];
$b = Rules::build(Rules::read($lobby));
same([array_keys($b['labels']), array_map(function ($r) { return [$r[1]['type'], $r[1]['ipprotocol'] ?? '', $r[1]['from']]; },
    rules_of(['rules' => array_slice($b['rules'], 26)]))], [[0, 3], [['match', '', '<__captiveportal_zone_3>'],
    ['match', '', '<__captiveportal_zone_3>'], ['match', '', '<__captiveportal_zone_3>'], ['pass', 'inet6', '<__captiveportal_zone_3>'],
    ['block', '', '<__captiveportal_zone_3>']]],
    'a second zone: its own table, an IPv6 network\'s pass IPv6 alone');

/* --- inspection (phase 2) ------------------------------------------------------------------------------ */

function inspected(array $ids, array $policy = [], array $general = [])
{
    return config(['OPNsense' => ['IDS' => ['general' => $ids], 'HotspotPolicy' => ['general' => $general,
        'policies' => ['policy' => array_merge(['inspect' => '1'], $policy)]]]]);
}

$in = Rules::read(config());
same([$in['ids'], $in['policies'][0]['inspect']], [['enabled' => false, 'mode' => 'pcap'], false],
    'Intrusion Detection not in config.xml: off, pcap, as its model\'s defaults; a policy without the field not inspected');
$divert = ['enabled' => '1', 'mode' => 'divert'];
same([Rules::inspection(Rules::read(inspected($divert))), Rules::inspection(Rules::read(inspected(['enabled' => '0', 'mode' => 'divert']))),
    Rules::inspection(Rules::read(inspected(['enabled' => '1', 'mode' => 'netmap']))),
    Rules::inspection(Rules::read(inspected(['enabled' => '1', 'mode' => 'pcap'])))], [null, 'ids_off', 'ids_mode', 'ids_mode'],
    'inspection ready only with Intrusion Detection on in Divert mode; off, or another mode, said');
$on = Rules::build(Rules::read(inspected($divert)));
$passes = array_merge(rules_of($on, 'pass', 'opt1'), rules_of($on, 'pass', 'opt2'));
$by = function ($family) use ($passes) {
    return array_values(array_unique(array_map(function ($r) { return $r[1]['divert-to'] ?? ''; },
        array_filter($passes, function ($r) use ($family) { return $r[1]['ipprotocol'] === $family; }))));
};
same([count($passes), $by('inet'), $by('inet6'), $on['policies'][P1]['inspect']],
    [count(array_merge(rules_of($built, 'pass', 'opt1'), rules_of($built, 'pass', 'opt2'))), ['8000'], [''], 'on'],
    'inspected, Intrusion Detection in Divert mode: every IPv4 pass handed to divert-to 8000, no IPv6 pass, and said');
same(array_values(array_filter(array_map(function ($r) { return $r[1]['type'] !== 'pass' && isset($r[1]['divert-to']) ?
    $r[1]['label'] : null; }, $on['rules']))), [], 'no mark and no block diverted: the firewall itself and the zone\'s segment never');
$v6 = array_values(array_filter(array_merge(rules_of($on, 'pass', 'opt1'), rules_of($on, 'pass', 'opt2')), function ($r) {
    return $r[1]['ipprotocol'] === 'inet6';
}));
$kept = array_values(array_intersect($on['labels'][0], $built['labels'][0]));
$v6labels = array_values(array_unique(array_map(function ($r) { return $r[1]['label']; }, $v6)));
sort($kept);
sort($v6labels);
same([count($v6) > 0, $kept === $v6labels, count($on['labels'][0]) === count($built['labels'][0]),
    substr(rules_of($on, 'pass', 'opt1')[0][1]['descr'], -11), substr($v6[0][1]['descr'], -11) === ', inspected'],
    [true, true, true, ', inspected', false],
    'inspection on: each IPv4 pass a new label, so Apply cuts what the old rules made, said in its description; IPv6 passes as they were');
foreach (['ids_off' => ['enabled' => '0', 'mode' => 'divert'], 'ids_mode' => ['enabled' => '1', 'mode' => 'netmap']] as $why => $ids) {
    $wait = Rules::build(Rules::read(inspected($ids)));
    same([$wait['policies'][P1]['inspect'], $wait['rules'] === $built['rules'], $wait['labels'] === $built['labels']],
        [$why, true, true], 'inspection asked, ' . $why . ': nothing diverted - the rules and labels as without it, and why said');
}
$free = Rules::build(Rules::read(inspected($divert, ['download' => '', 'upload' => ''])));
$p = rules_of($free, 'pass', 'opt1')[0][1];
same([isset($p['shaper1']), isset($p['dn']), $p['tag'] ?? null, $p['divert-to'] ?? null], [false, false, '"hotspot_limit"', '8000'],
    'inspected without a limit: the tag set all the same, so XGS: Settings keeps the connection with the host for Suricata');
$bare = Rules::build(Rules::read(inspected($divert, [], ['tag' => ''])));
$p = rules_of($bare, 'pass', 'opt1')[0][1];
same([isset($p['tag']), $p['divert-to'] ?? null], [false, '8000'], 'inspected, no tag set: diverted, no tag');
$asked = Rules::build(Rules::read(config(['OPNsense' => ['IDS' => ['general' => $divert]]])));
same([$asked['policies'][P1]['inspect'], $asked['rules'] === $built['rules']], [null, true],
    'a policy that does not ask for inspection: nothing diverted while Suricata is in Divert mode');
foreach ([['plugin_off', ['general' => ['enabled' => '0']]], ['off', ['policies' => ['policy' => ['enabled' => '0']]]]] as $case) {
    $b = Rules::build(Rules::read(array_replace_recursive(inspected($divert), ['OPNsense' => ['HotspotPolicy' => $case[1]]])));
    same([$b['policies'][P1]['state'], $b['policies'][P1]['inspect'], $b['rules']], [$case[0], null, []],
        'inspection asked, the policy not in force (' . $case[0] . '): nothing, and no inspection said');
}

echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
exit($failed ? 1 : 0);
