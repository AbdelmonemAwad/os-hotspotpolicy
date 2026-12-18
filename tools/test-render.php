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
 * The rules library OPNsense\HotspotPolicy\Rules builds, written out by OPNsense's own FilterRule as a filter
 * reload writes them into pf's ruleset: the conf keys the hook hands registerFilterRule() checked against the
 * code that reads them, not against what this plugin believes that code does.
 *
 * It needs OPNsense's library: OPNSENSE_TREE names a /usr/local of an OPNsense tree (a firewall's, or a
 * checkout of opnsense/core's src), from which Firewall/Rule.php, FilterRule.php and Util.php are loaded as
 * they are. The Alias and Traffic Shaper models they ask are stand-ins with this test's aliases and pipes.
 * Without OPNSENSE_TREE it says so and checks nothing (CI has no OPNsense).
 *
 * What is checked: each rule as pf text - the marks match rules, neither quick nor logged nor with a reply-to,
 * each with its tag: what goes past the firewall, each destination, the zone's own segment one line an entry
 * with its device's broadcast as pf's (device:broadcast); each pass quick past the firewall for its mark with
 * its family, keep state, the download pipe as dnpipe (0, down), and the plugin's tag quoted, a pfctl keyword
 * among the names it can be; the block quick for what is still marked past the firewall; the upload pipe on
 * the way out, a floating match rule per family received-on the zone's interface for the plugin's tag,
 * dnpipe up; the labels; an alias written as its macro and an interface's network as pf's dynamic network;
 * an inspected IPv4 pass with divert-to 8000 after its download pipe and the tag, its IPv6 pass without it,
 * one without a limit tagged too; and no rule commented out.
 *
 *   OPNSENSE_TREE=/usr/local php tools/test-render.php
 */

namespace OPNsense\Firewall {
    if (getenv('OPNSENSE_TREE')) {
        class Alias
        {
            public $aliases;

            public function __construct()
            {
                $rows = [(object)['name' => 'servers', 'type' => 'host'], (object)['name' => 'webports', 'type' => 'port']];
                $this->aliases = (object)['alias' => new class ($rows) {
                    private $rows;

                    public function __construct($rows)
                    {
                        $this->rows = $rows;
                    }

                    public function iterateItems()
                    {
                        foreach ($this->rows as $i => $row) {
                            yield 'u' . $i => $row;
                        }
                    }
                }];
            }
        }
    }
}

namespace OPNsense\TrafficShaper {
    class TrafficShaper
    {
        public static $targets = [];

        public function fetchAllTargets()
        {
            return self::$targets;
        }
    }
}

namespace {
    $tree = getenv('OPNSENSE_TREE');
    if (!$tree) {
        echo "skipped: OPNSENSE_TREE does not name an OPNsense tree, so nothing was written out\n";
        exit(0);
    }
    $lib = rtrim($tree, '/') . '/opnsense/mvc/app/library/OPNsense/Firewall/';
    foreach (['Util.php', 'Rule.php', 'FilterRule.php'] as $file) {
        if (!is_file($lib . $file)) {
            echo "FAIL $lib$file is not there\n";
            exit(1);
        }
        require $lib . $file;
    }
    require dirname(__DIR__) . '/src/opnsense/mvc/app/library/OPNsense/HotspotPolicy/Rules.php';

    use OPNsense\Firewall\FilterRule;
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

    $z = '11111111-1111-4111-8111-111111111111';
    $pipes = [
        'down4' => ['d4d4d4d4-d4d4-4d4d-8d4d-d4d4d4d4d4d4', 10000, 'dst-ip'],
        'down6' => ['d6d6d6d6-d6d6-4d6d-8d6d-d6d6d6d6d6d6', 10001, 'dst-ip6'],
        'up4' => ['e4e4e4e4-e4e4-4e4e-8e4e-e4e4e4e4e4e4', 10002, 'src-ip'],
        'up6' => ['e6e6e6e6-e6e6-4e6e-8e6e-e6e6e6e6e6e6', 10003, 'src-ip6'],
    ];
    $rows = [];
    $record = [];
    foreach ($pipes as $slot => $pipe) {
        list($uuid, $number, $mask) = $pipe;
        $rows[] = ['@attributes' => ['uuid' => $uuid], 'number' => (string)$number, 'enabled' => '1', 'mask' => $mask,
            'origin' => 'HotspotPolicy', 'bandwidth' => '10', 'bandwidthMetric' => 'Mbit', 'description' => 'x'];
        $record[] = $slot . '=' . $uuid . ':0123456789abcdef';
        // what the Traffic Shaper's fetchAllTargets() gives FilterRule for a pipe that is switched on
        \OPNsense\TrafficShaper\TrafficShaper::$targets[$uuid] = ['description' => 'x', 'id' => (string)$number, 'type' => 'dnpipe'];
    }

    function render($config)
    {
        $interfaces = ['lan' => ['if' => 'igb1', 'descr' => 'LAN'], 'opt1' => ['if' => 'igb2', 'descr' => 'Guests']];
        $gateways = [];
        $out = [];
        foreach (Rules::build(Rules::read($config))['rules'] as $rule) {
            $conf = $rule[1];
            $conf['#priority'] = $rule[0];
            // a rule whose destination is a list is written as a line an entry, as Rule.php's reader() makes them
            foreach (explode("\n", trim((string)(new FilterRule($interfaces, $gateways, $conf)))) as $line) {
                $out[] = $line;
            }
        }
        return $out;
    }

    $config = function ($destinations, $download, $upload, $tag = 'hotspot_limit', $inspect = false) use ($z, $rows, $record) {
        return [
            'interfaces' => ['lan' => ['if' => 'igb1'], 'opt1' => ['if' => 'igb2']],
            'OPNsense' => [
                'HotspotPolicy' => ['general' => ['enabled' => '1', 'tag' => $tag], 'policies' => ['policy' => [
                    '@attributes' => ['uuid' => 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'], 'enabled' => '1', 'zone' => $z,
                    'destinations' => $destinations, 'download' => $download, 'upload' => $upload, 'pipes' => implode(',', $record),
                    'inspect' => $inspect ? '1' : '0']]],
                'captiveportal' => ['zones' => ['zone' => ['@attributes' => ['uuid' => $z], 'enabled' => '1', 'zoneid' => '0',
                    'interfaces' => 'opt1', 'disableRules' => '0', 'description' => 'Guests']]],
                'Firewall' => ['Alias' => ['aliases' => ['alias' => ['name' => 'servers', 'type' => 'host']]]],
                'TrafficShaper' => ['pipes' => ['pipe' => $rows]],
                // Intrusion Detection on in Divert mode, for an inspected policy
                'IDS' => ['general' => ['enabled' => $inspect ? '1' : '0', 'mode' => 'divert']],
            ],
        ];
    };

    $text = render($config('198.51.100.0/25,servers,lan', '20', '5'));
    $built = Rules::build(Rules::read($config('198.51.100.0/25,servers,lan', '20', '5')));
    $tag = $built['rules'][1][1]['tag'];
    $label = $built['rules'][5][1]['label'];
    $zone = 'on igb2 from {<__captiveportal_zone_0>} ';
    check(count($text) === 18, 'a list of three: eighteen rules written, the zone\'s segment one an entry - got ' . count($text));
    check(strpos(implode("\n", $text), '#debug') === false && !preg_grep('/^#/', $text),
        'no rule commented out, no conversion failure noted');
    check(strpos($text[0], 'match in ' . $zone . 'to {!(self)} tag hsp_0_past label "hsp-0-past"') === 0,
        'the first mark: what goes past the firewall - ' . $text[0]);
    check(strpos($text[1], 'match in ' . $zone . 'to {198.51.100.0/25} tag ' . $tag . ' label "hsp-0-to-') === 0,
        'a destination\'s mark: to the network, with its tag - ' . $text[1]);
    check(strpos($text[2], 'match in ' . $zone . 'to $servers tag ') === 0, 'an alias as its macro - ' . $text[2]);
    check(strpos($text[3], 'to {(igb1:network)} tag ') !== false, 'an interface\'s network as pf\'s dynamic network - ' . $text[3]);
    $segment = array_map(function ($line) {
        return preg_match('/^match in on igb2 from \{<__captiveportal_zone_0>\} to \{([^}]+)\} tag hsp_0_local label "hsp-0-local"/',
            $line, $m) ? $m[1] : $line;
    }, array_slice($text, 4, 6));
    check($segment === ['224.0.0.0/4', '255.255.255.255', '(igb2:broadcast)', '169.254.0.0/16', 'ff00::/8', 'fe80::/10'],
        'the zone\'s own segment marked last, a line an entry, its device\'s broadcast as pf\'s own - ' . json_encode($segment));
    check(!preg_grep('/^match .*\b(quick|log|reply-to)\b/', $text), 'no mark quick, logged or with a reply-to');
    check(strpos($text[10], 'pass in log quick on igb2 inet from {<__captiveportal_zone_0>} to {!(self)} keep state tag "hotspot_limit" ' .
        'tagged ' . $tag . ' dnpipe (0, 10000) label "' . $label . '"') === 0,
        'the pass: quick, its family, past the firewall, keep state, the plugin\'s tag, for the mark\'s tag, the download pipe - '
        . $text[10]);
    check(strpos($text[12], 'pass in log quick on igb2 inet6 ') === 0 && strpos($text[12], 'dnpipe (0, 10001)') !== false,
        'the IPv6 pass with the IPv6 download pipe - ' . $text[12]);
    check(strpos($text[16] ?? '', 'match out inet from {any} to {any} received-on igb2 tagged "hotspot_limit" dnpipe 10002 label "hsp-0-up"') === 0 &&
        strpos($text[17] ?? '', 'match out inet6 from {any} to {any} received-on igb2 tagged "hotspot_limit" dnpipe 10003 label "hsp-0-up"') === 0,
        'the uploads on their way out: a match per family, on no interface, from and to any, received-on the zone\'s, for the tag, the upload pipe - '
        . ($text[16] ?? '') . ' | ' . ($text[17] ?? ''));
    check(!preg_grep('/^match out .*\b(quick|log|reply-to|from {<)\b/', $text), 'no match on the way out quick, logged, with a reply-to or the zone table as its source (from {any})');
    check(strpos($text[15], 'block in log quick ' . $zone . 'to {!(self)} tagged hsp_0_past label "hsp-0-block"') === 0,
        'the block: quick, what is still marked past the firewall - ' . $text[15]);

    $down = render($config('any', '20', ''));
    check(count($down) === 9 && strpos($down[7], 'pass in log quick on igb2 inet from {<__captiveportal_zone_0>} to {!(self)} keep state ' .
        'tag "hotspot_limit" tagged hsp_0_past dnpipe (0, 10000) label') === 0,
        'any with a download limit alone: the marks, then a pass per family for what is past the firewall, dnpipe (0, down) - ' .
        ($down[7] ?? ''));
    $up = render($config('any', '', '5'));
    check(strpos($up[7] ?? '', 'dnpipe') === false && strpos($up[7] ?? '', ' tag "hotspot_limit" ') !== false &&
        strpos($up[9] ?? '', 'match out inet from {any} to {any} received-on igb2 tagged "hotspot_limit" dnpipe 10002 ') === 0,
        'an upload limit alone: the tag and no pipe on the pass, dnpipe up on the way out - ' . ($up[7] ?? '') . ' | ' . ($up[9] ?? ''));
    $untagged = render($config('any', '', '5', ''));
    check(strpos($untagged[9] ?? '', 'match out inet from {any} to {any} received-on igb2 dnpipe 10002 ') === 0,
        'no tag set: the upload on its way out by the interface it came in on alone - ' . ($untagged[9] ?? ''));
    $keyword = render($config('any', '20', '5', 'limit'));
    check(strpos($keyword[7] ?? '', ' keep state tag "limit" tagged hsp_0_past dnpipe (0, 10000) ') !== false &&
        strpos($keyword[9] ?? '', ' tagged "limit" dnpipe 10002 ') !== false,
        'a tag that is one of pfctl\'s keywords written quoted, so pfctl reads a name - ' . ($keyword[7] ?? ''));
    $free = render($config('any', '', ''));
    check(strpos($free[7] ?? '', 'dnpipe') === false && strpos($free[7] ?? '', ' tag ') === false,
        'no limit: no pipe, no tag - ' . ($free[7] ?? ''));
    $inspected = render($config('any', '20', '5', 'hotspot_limit', true));
    check(count($inspected) === 11 && strpos($inspected[7], ' keep state tag "hotspot_limit" tagged hsp_0_past dnpipe (0, 10000) ' .
        'divert-to 8000 label "hsp-0-') !== false && strpos($inspected[8], 'pass in log quick on igb2 inet6 ') === 0 &&
        strpos($inspected[8], 'divert-to') === false && strpos($inspected[8], ' tag "hotspot_limit" ') !== false,
        'inspected: the IPv4 pass handed to Suricata\'s divert port after its download pipe, its tag kept; the IPv6 pass not diverted - ' .
        ($inspected[7] ?? '') . ' / ' . ($inspected[8] ?? ''));
    $looked = render($config('198.51.100.0/25', '', '', 'hotspot_limit', true));
    check(strpos($looked[8] ?? '', ' keep state tag "hotspot_limit" tagged ') !== false && strpos($looked[8] ?? '', 'divert-to 8000 label') !==
        false && strpos($looked[8] ?? '', 'dnpipe') === false && !preg_grep('/^(match|block) .*divert-to/', $looked),
        'inspected without a limit: divert-to and the tag, no pipe; no mark and no block diverted - ' . ($looked[8] ?? ''));

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
