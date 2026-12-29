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
 * scripts/hotspotpolicy/apply.php and status.php run as configd runs them, with stand-ins for what they reach
 * of OPNsense - a script/load_phalcon.php of this test's on PHP's include path giving Config (config.xml as a
 * JSON file here), Backend, and the Traffic Shaper's and the plugin's models over it, as an ArrayField adds,
 * deletes, numbers and saves rows - and for pfctl and dnctl: small shell scripts that answer from files and
 * write down how they were called. library OPNsense\HotspotPolicy\Rules and Pipes are the real ones.
 *
 * What is checked: Apply on a fresh policy makes its four pipes - numbers from 10000, masked per client, the
 * plugin's origin and description - records each with its fingerprint as written, saves once, reloads the
 * shaper as its page does, and writes apply.json with each zone's labels and what pf held before; Apply again
 * changes nothing and reloads nothing; a limit changed writes its pipes again in place; a pipe changed by hand
 * is kept and said, until taken back - then a new one is made and the edited one goes; a limit cleared takes
 * its pipes out of the model, and their numbers dummynet still holds go into apply.json for cut.py to delete
 * after the filter reload, never before it - with those an earlier Apply left, still held and not given to a
 * pipe since; a pipe a rule would name that dummynet does not
 * hold after the reload fails the Apply, so the page reloads no filter; a refusal of the models saves
 * nothing; --off switches the plugin off; --remove takes out every pipe of its own and the plugin's own
 * section, and leaves one the owner's rules name; a bad id for --reclaim is refused; a save that fails or a
 * configuration that cannot be read stops it with one JSON answer that says why, exit 0; config.xml is locked
 * before anything of it is read, so what another page saves meanwhile is still there. And status.php: each
 * policy in force or why not, applied or not against pf's labels, its clients from the zone's table, its
 * pipes changed by hand, the tag against XGS: Settings', the last Apply; inspection as pf's rules hold it - on
 * once pf diverts the zone, at the next Apply while it does not yet, still diverting and so closed when
 * Intrusion Detection is turned off or out of Divert mode after an Apply, asked or not, waiting, not known
 * while pf's rules cannot be read; the zones inspected, whether Suricata runs through a stand-in pgrep, read
 * only where a policy asks for it - and Apply's note for one that waits; and the same answer when the
 * configuration cannot be read.
 *
 *   php tools/test-apply.php
 */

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

$root = dirname(__DIR__);
$tmp = sys_get_temp_dir() . '/hsp-apply-' . getmypid();
@mkdir($tmp . '/inc/script', 0755, true);
@mkdir($tmp . '/state', 0750, true);
/* the temporary folder goes whatever stops the test, a fatal error among them */
register_shutdown_function(function () use ($tmp) {
    exec('rm -rf ' . escapeshellarg($tmp));
});

/* --- the stand-ins ------------------------------------------------------------------------------------- */

$library = $root . '/src/opnsense/mvc/app/library/OPNsense/HotspotPolicy';
file_put_contents($tmp . '/inc/script/load_phalcon.php', '<?php
namespace OPNsense\Core {
    class Config
    {
        private static $me = null;
        public $data;
        public $root;
        public static function getInstance()
        {
            if (self::$me === null) {
                self::$me = new self();
                self::$me->data = json_decode(file_get_contents(getenv("TEST_CONFIG")), true);
                /* another page saves right after this process met the configuration */
                if (getenv("TEST_OTHER_SAVES")) {
                    $other = self::$me->data;
                    $other["interfaces"]["opt9"] = ["if" => "igb9"];
                    file_put_contents(getenv("TEST_CONFIG"), json_encode($other));
                }
            }
            return self::$me;
        }
        /* as OPNsense has it: the lock, then the file read again */
        public function lock($reload = true)
        {
            $this->log("lock");
            if ($reload) {
                $this->data = json_decode(file_get_contents(getenv("TEST_CONFIG")), true);
            }
            return $this;
        }
        public function log($what)
        {
            file_put_contents(getenv("TEST_LOG"), $what . "\n", FILE_APPEND);
        }
        public function toArray()
        {
            $this->log("read");
            if (getenv("TEST_THROW_READ")) {
                throw new \RuntimeException("the configuration cannot be read");
            }
            if ($this->root !== null && !isset($this->root->OPNsense->HotspotPolicy)) {
                unset($this->data["OPNsense"]["HotspotPolicy"]);
            }
            return $this->data;
        }
        public function object()
        {
            $this->log("read");
            if ($this->root === null) {
                $this->root = (object)["OPNsense" => (object)(isset($this->data["OPNsense"]["HotspotPolicy"]) ?
                    ["HotspotPolicy" => true] : [])];
            }
            return $this->root;
        }
        public function save()
        {
            if (getenv("TEST_THROW_SAVE")) {
                throw new \RuntimeException("No space left on device");
            }
            $this->toArray();
            file_put_contents(getenv("TEST_CONFIG"), json_encode($this->data));
            $this->log("save");
        }
    }
    class Backend
    {
        public function configdRun($event)
        {
            file_put_contents(getenv("TEST_LOG"), "configd " . $event . "\n", FILE_APPEND);
            $said = json_decode((string)getenv("TEST_RELOAD"), true);
            return ($said[$event] ?? "OK") . "\n";
        }
    }
}
namespace OPNsense\Test {
    class Node
    {
        public $row;
        public function __construct(array &$row)
        {
            $this->row = &$row;
        }
        public function __get($name)
        {
            return (string)($this->row[$name] ?? "");
        }
        public function __set($name, $value)
        {
            $this->row[$name] = (string)$value;
        }
        public function setNodes($data)
        {
            foreach ($data as $k => $v) {
                $this->row[$k] = (string)$v;
            }
        }
        public function getAttribute($key)
        {
            return $this->row["@attributes"][$key] ?? null;
        }
    }
    class Rows
    {
        public $rows;
        public $defaults;
        public function __construct(array $rows, array $defaults)
        {
            $this->rows = $rows;
            $this->defaults = $defaults;
        }
        public function iterateItems()
        {
            foreach (array_keys($this->rows) as $i) {
                yield $this->rows[$i]["@attributes"]["uuid"] => new Node($this->rows[$i]);
            }
        }
        public function add()
        {
            $n = count($this->rows) + 1;
            $this->rows[] = array_merge(["@attributes" => ["uuid" => sprintf("cccccccc-cccc-4ccc-8ccc-%012d", $n)]],
                $this->defaults);
            return new Node($this->rows[count($this->rows) - 1]);
        }
        public function del($uuid)
        {
            foreach ($this->rows as $i => $row) {
                if ($row["@attributes"]["uuid"] === $uuid) {
                    unset($this->rows[$i]);
                }
            }
            $this->rows = array_values($this->rows);
        }
    }
    function rows($node)
    {
        if (!is_array($node) || $node === []) {
            return [];
        }
        return array_key_first($node) === 0 ? $node : [$node];
    }
    function refuse()
    {
        $refused = getenv("TEST_REFUSE");
        if ($refused) {
            throw new \Exception("[model] " . $refused);
        }
    }
}
namespace OPNsense\TrafficShaper {
    class TrafficShaper
    {
        public $pipes;
        public function __construct()
        {
            $c = \OPNsense\Core\Config::getInstance();
            $c->log("read");
            $this->pipes = (object)["pipe" => new \OPNsense\Test\Rows(\OPNsense\Test\rows($c->data["OPNsense"]["TrafficShaper"]["pipes"]["pipe"] ?? ""),
                ["number" => "", "enabled" => "1", "bandwidth" => "", "bandwidthMetric" => "Kbit", "queue" => "",
                "mask" => "none", "buckets" => "", "scheduler" => "", "codel_enable" => "0", "codel_target" => "",
                "codel_interval" => "", "codel_ecn_enable" => "0", "pie_enable" => "0", "fqcodel_quantum" => "",
                "fqcodel_limit" => "", "fqcodel_flows" => "", "origin" => "", "delay" => "", "description" => ""])];
        }
        public function newPipeNumber()
        {
            $all = [];
            foreach ($this->pipes->pipe->iterateItems() as $node) {
                $all[] = (int)$node->number;
            }
            for ($n = 10000; in_array($n, $all, true); $n++) {
            }
            return $n;
        }
        public function serializeToConfig()
        {
            \OPNsense\Test\refuse();
            $c = \OPNsense\Core\Config::getInstance();
            if (!is_array($c->data["OPNsense"]["TrafficShaper"]["pipes"] ?? null)) {
                $c->data["OPNsense"]["TrafficShaper"]["pipes"] = [];
            }
            $c->data["OPNsense"]["TrafficShaper"]["pipes"]["pipe"] = $this->pipes->pipe->rows;
        }
    }
}
namespace OPNsense\HotspotPolicy {
    require "' . $library . '/Rules.php";
    require "' . $library . '/Pipes.php";
    class HotspotPolicy
    {
        public $general;
        public $policies;
        public function __construct()
        {
            $c = \OPNsense\Core\Config::getInstance();
            $c->log("read");
            $this->general = new \OPNsense\Test\Node($c->data["OPNsense"]["HotspotPolicy"]["general"]);
            $this->policies = (object)["policy" => new \OPNsense\Test\Rows(\OPNsense\Test\rows($c->data["OPNsense"]["HotspotPolicy"]["policies"]["policy"] ?? ""), [])];
        }
        public function serializeToConfig()
        {
            $c = \OPNsense\Core\Config::getInstance();
            $c->data["OPNsense"]["HotspotPolicy"]["general"] = $this->general->row;
            if (!is_array($c->data["OPNsense"]["HotspotPolicy"]["policies"] ?? null)) {
                $c->data["OPNsense"]["HotspotPolicy"]["policies"] = [];
            }
            $c->data["OPNsense"]["HotspotPolicy"]["policies"]["policy"] = $this->policies->policy->rows;
        }
    }
}
');

file_put_contents($tmp . '/pfctl', "#!/bin/sh\necho \"pfctl \$*\" >> \"\$TEST_LOG\"\ncase \"\$*\" in\n" .
    "\"-sr\") cat \"\$TEST_PF_RULES\" 2>/dev/null ;;\n" .
    "\"-t __captiveportal_zone_0 -T show\") printf '   192.0.2.150\\n   192.0.2.151\\n   2001:db8:1::150\\n' ;;\n" .
    "*) exit 1 ;;\nesac\n");
file_put_contents($tmp . '/dnctl', "#!/bin/sh\necho \"dnctl \$*\" >> \"\$TEST_LOG\"\ncase \"\$*\" in\n" .
    "\"pipe show\") cat \"\$TEST_DUMMYNET\" 2>/dev/null ;;\nesac\n");
chmod($tmp . '/pfctl', 0755);
chmod($tmp . '/dnctl', 0755);

const Z = '11111111-1111-4111-8111-111111111111';
const P = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

function base()
{
    return [
        'interfaces' => ['lan' => [], 'opt1' => ['if' => 'igb2']],
        'OPNsense' => [
            'HotspotPolicy' => ['general' => ['enabled' => '1', 'tag' => 'hotspot_limit'], 'policies' => ['policy' => [
                '@attributes' => ['uuid' => P], 'enabled' => '1', 'zone' => Z, 'destinations' => 'any', 'download' => '20',
                'upload' => '5', 'description' => '', 'pipes' => '']]],
            'captiveportal' => ['zones' => ['zone' => ['@attributes' => ['uuid' => Z], 'enabled' => '1', 'zoneid' => '0',
                'interfaces' => 'opt1', 'disableRules' => '0', 'description' => 'Guests']]],
            'TrafficShaper' => ['pipes' => ''],
            'XGS' => ['general' => ['flow_tag' => 'hotspot_limit']],
        ],
    ];
}

function run_script($script, array $config, array $args = [], array $env = [])
{
    global $tmp, $root;
    file_put_contents($tmp . '/config.json', json_encode($config));
    file_put_contents($tmp . '/log', '');
    $environment = array_merge([
        'TEST_CONFIG' => $tmp . '/config.json', 'TEST_LOG' => $tmp . '/log', 'TEST_PF_RULES' => $tmp . '/rules',
        'TEST_DUMMYNET' => $tmp . '/dummynet', 'HOTSPOTPOLICY_STATE' => $tmp . '/state', 'HOTSPOTPOLICY_LOCK' => $tmp . '/lock',
        'HOTSPOTPOLICY_DNCTL' => $tmp . '/dnctl', 'HOTSPOTPOLICY_PFCTL' => $tmp . '/pfctl',
        'HOTSPOTPOLICY_PROJECT' => $tmp . '/xgs', 'PATH' => getenv('PATH'),
    ], $env);
    $cmd = 'php -d include_path=' . escapeshellarg($tmp . '/inc') . ' ' .
        escapeshellarg($root . '/src/opnsense/scripts/hotspotpolicy/' . $script);
    foreach ($args as $arg) {
        $cmd .= ' ' . escapeshellarg($arg);
    }
    $proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $environment);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    $code = proc_close($proc);
    return ['code' => $code, 'answer' => json_decode(trim($out), true), 'raw' => $out . $err,
        'config' => json_decode(file_get_contents($tmp . '/config.json'), true),
        'log' => array_values(array_filter(explode("\n", file_get_contents($tmp . '/log'))))];
}

function pipes_of($config)
{
    $rows = $config['OPNsense']['TrafficShaper']['pipes']['pipe'] ?? [];
    return is_array($rows) && $rows !== [] ? (array_key_first($rows) === 0 ? $rows : [$rows]) : [];
}

function held(array $numbers)
{
    global $tmp;
    file_put_contents($tmp . '/dummynet', implode('', array_map(function ($n) {
        return sprintf("%d:  20.000 Mbit/s    0 ms burst 0\n", $n);
    }, $numbers)));
}

/* --- Apply ------------------------------------------------------------------------------------------- */

file_put_contents($tmp . '/rules', '');
held([10000, 10001, 10002, 10003]);
$first = run_script('apply.php', base());
$pipes = pipes_of($first['config']);
check($first['code'] === 0 && ($first['answer']['status'] ?? '') === 'ok', 'Apply: one JSON answer, ok, exit 0 - ' . $first['raw']);
check(array_map(function ($p) {
    return [$p['number'], $p['mask'], $p['bandwidth'], $p['bandwidthMetric'], $p['origin']];
}, $pipes) === [['10000', 'dst-ip', '20', 'Mbit', 'HotspotPolicy'], ['10001', 'dst-ip6', '20', 'Mbit', 'HotspotPolicy'],
    ['10002', 'src-ip', '5', 'Mbit', 'HotspotPolicy'], ['10003', 'src-ip6', '5', 'Mbit', 'HotspotPolicy']],
    'Apply on a new policy: four pipes from 10000, per client by their masks, the plugin\'s by their origin');
check($pipes[0]['description'] === 'Hotspot Policy: Guests, download per client (IPv4)', 'a pipe\'s description names its zone and what it limits');
$policy = $first['config']['OPNsense']['HotspotPolicy']['policies']['policy'][0];
$record = \call_user_func(function () use ($root, $policy) {
    require_once $root . '/src/opnsense/mvc/app/library/OPNsense/HotspotPolicy/Rules.php';
    return \OPNsense\HotspotPolicy\Rules::record($policy['pipes']);
});
$ok = count($record) === 4;
foreach ($pipes as $p) {
    $fields = $p;
    unset($fields['@attributes']);
    $slot = ($p['mask'][0] === 'd' ? 'down' : 'up') . (substr($p['mask'], -1) === '6' ? '6' : '4');
    $ok = $ok && $record[$slot]['uuid'] === $p['@attributes']['uuid'] &&
        $record[$slot]['hash'] === \OPNsense\HotspotPolicy\Rules::pipeHash($fields);
}
check($ok, 'the policy\'s record: each slot\'s pipe and its fingerprint as written');
check(array_values(array_filter($first['log'], function ($l) {
    return strpos($l, 'configd') === 0 || $l === 'save';
})) === ['save', 'configd template reload OPNsense/Shaper', 'configd template reload OPNsense/IPFW', 'configd shaper reload',
    'configd ipfw reload'], 'saved once, then the shaper reloaded as its page does - ' . json_encode($first['log']));
$apply = json_decode(file_get_contents($tmp . '/state/apply.json'), true);
check(count($apply['expected']['0'] ?? []) === 2 && $apply['before'] === [] && $apply['mode'] === 'apply' &&
    $apply['status'] === 'ok', 'apply.json: the zone\'s two passes (any, IPv4 and IPv6), and nothing of the plugin\'s in pf before');
check(($apply['devices'] ?? null) === ['0' => ['igb2']], 'apply.json: each zone\'s devices, for the cut - ' .
    json_encode($apply['devices'] ?? null));
check(count($first['answer']['changes']) === 4 && strpos($first['answer']['changes'][0], 'pipe 10000: Guests, download IPv4 made') === 0,
    'what Apply did, a line a pipe - ' . json_encode($first['answer']['changes']));

file_put_contents($tmp . '/rules', 'pass in log quick on igb2 inet from {<__captiveportal_zone_0>} to {!(self)} label "' .
    $apply['expected']['0'][0] . '"' . "\n");
$again = run_script('apply.php', $first['config']);
check($again['answer']['changes'] === [] && !in_array('save', $again['log'], true) && !preg_grep('/^configd/', $again['log']),
    'Apply again: nothing changed, nothing saved, nothing reloaded');
$apply = json_decode(file_get_contents($tmp . '/state/apply.json'), true);
check(array_keys($apply['before']) === [0] && count($apply['before']['0']) === 1, 'apply.json: the plugin\'s labels pf held before');

$faster = $first['config'];
$faster['OPNsense']['HotspotPolicy']['policies']['policy'][0]['download'] = '50';
$changed = run_script('apply.php', $faster);
$pipes = pipes_of($changed['config']);
check([$pipes[0]['number'], $pipes[0]['bandwidth'], $pipes[1]['bandwidth'], $pipes[2]['bandwidth']] === ['10000', '50', '50', '5'] &&
    count($changed['answer']['changes']) === 2, 'a limit changed: its two pipes written again in place, the same numbers');

$said = ['template reload OPNsense/Shaper' => 'ERR', 'template reload OPNsense/IPFW' => ''];
$said['ipfw reload'] = 'Error (1)';
$stuck = run_script('apply.php', $faster, [], ['TEST_RELOAD' => json_encode($said)]);
$ok = $stuck['answer']['status'] === 'ok' && $changed['answer']['warnings'] === [];
$ok = $ok && $stuck['answer']['warnings'] === ['template reload OPNsense/Shaper: ERR',
    'template reload OPNsense/IPFW: no answer', 'ipfw reload: Error (1)'];
check($ok, 'each part of the shaper\'s reload that did not answer OK: said, with its answer - ' . $stuck['raw']);

$edited = $changed['config'];
$edited['OPNsense']['TrafficShaper']['pipes']['pipe'][2]['delay'] = '30';
$kept = run_script('apply.php', $edited);
check(pipes_of($kept['config'])[2]['delay'] === '30' &&
    $kept['answer']['changes'] === ['pipe 10002: Guests, upload IPv4 changed by hand, kept as it is'],
    'a pipe changed by hand: kept as it is, and said - ' . json_encode($kept['answer']['changes']));
held([10000, 10001, 10002, 10003, 10004]);
$taken = run_script('apply.php', $kept['config'], ['--reclaim', P]);
$numbers = array_map(function ($p) {
    return $p['number'];
}, pipes_of($taken['config']));
$tidy = json_decode(file_get_contents($tmp . '/state/apply.json'), true)['tidy'] ?? null;
check($numbers === ['10000', '10001', '10003', '10004'] && !preg_grep('/^dnctl pipe .* delete$/', $taken['log']) && $tidy === [10002] &&
    $taken['answer']['tidy'] === [10002], 'taken back: a new pipe made as the plugin makes it, the edited one taken out of the model; '
    . 'its number left in dummynet until the filter is reloaded, for cut.py - ' . json_encode([$numbers, $taken['log'], $tidy]));
$resting = $kept['config'];
$resting['OPNsense']['HotspotPolicy']['policies']['policy'][0]['enabled'] = '0';
$rest = run_script('apply.php', $resting);
$record = \OPNsense\HotspotPolicy\Rules::record($rest['config']['OPNsense']['HotspotPolicy']['policies']['policy'][0]['pipes']);
check(array_map(function ($p) {
    return $p['number'];
}, pipes_of($rest['config'])) === ['10002'] && array_keys($record) === ['up4'] &&
    in_array('pipe 10002: no policy needs it, left in place - changed by hand, its policy does not use it now', $rest['answer']['changes'], true),
    'its policy switched off: the pipe changed by hand kept as it is and in the record, said; the others taken out - ' .
    json_encode($rest['answer']['changes']));
$s = run_script('status.php', $rest['config'])['answer'];
check($s['counts']['by_hand'] === 1 && $s['policies'][0]['pipes']['up4'] === ['number' => 10002, 'state' => 'by_hand'] && $s['orphans'] === 0,
    'status: that pipe named in its row as changed by hand, and not as one Apply would take out');
held([10000, 10001, 10002, 10003, 10004]);
$bad = run_script('apply.php', $kept['config'], ['--reclaim', 'x; reboot']);
check(($bad['answer']['status'] ?? '') === 'failed' && !in_array('save', $bad['log'], true), 'taken back with an id that is none: refused');

$cleared = $taken['config'];
$cleared['OPNsense']['HotspotPolicy']['policies']['policy'][0]['upload'] = '';
held([10000, 10001, 10003, 10004]);
$gone = run_script('apply.php', $cleared);
check(count(pipes_of($gone['config'])) === 2 && !preg_grep('/^dnctl pipe .* delete$/', $gone['log']) &&
    json_decode(file_get_contents($tmp . '/state/apply.json'), true)['tidy'] === [10003, 10004],
    'the upload limit cleared: its pipes out of the model, their numbers for cut.py - the one an earlier Apply left and '
    . 'dummynet no longer holds not among them - ' . json_encode($gone['log']));
held([10000, 10001, 10003, 10004]);
$later = run_script('apply.php', $gone['config']);
check($later['answer']['changes'] === [] && json_decode(file_get_contents($tmp . '/state/apply.json'), true)['tidy'] === [10003, 10004],
    'Apply again before the cut deleted them: the numbers dummynet still holds listed again');
$reborn = $gone['config'];
$reborn['OPNsense']['HotspotPolicy']['policies']['policy'][0]['upload'] = '5';
held([10000, 10001, 10002, 10003, 10004]);
$back = run_script('apply.php', $reborn);
check(array_map(function ($p) {
    return $p['number'];
}, pipes_of($back['config'])) === ['10000', '10001', '10002', '10003'] &&
    json_decode(file_get_contents($tmp . '/state/apply.json'), true)['tidy'] === [10004],
    'a number given to a new pipe since: not deleted; the other still listed - ' . json_encode(pipes_of($back['config'])));

held([]);
$missing = run_script('apply.php', base());
check(($missing['answer']['status'] ?? '') === 'failed' && count($missing['answer']['errors']) === 4 &&
    strpos($missing['answer']['errors'][0], 'is not in dummynet') !== false,
    'pipes dummynet does not hold after the reload: Apply failed, so the page reloads no filter');

held([10000, 10001, 10002, 10003]);
$refused = run_script('apply.php', base(), [], ['TEST_REFUSE' => 'bandwidth out of range']);
check(($refused['answer']['status'] ?? '') === 'failed' && !in_array('save', $refused['log'], true) &&
    pipes_of($refused['config']) === [], 'the models refusing a change: nothing saved, the refusal said - ' . $refused['raw']);

$full = run_script('apply.php', base(), [], ['TEST_THROW_SAVE' => '1']);
check($full['code'] === 0 && ($full['answer']['status'] ?? '') === 'failed' &&
    strpos($full['answer']['errors'][0] ?? '', 'Apply stopped: RuntimeException: No space left on device') === 0,
    'a save that fails (a full disk): one JSON answer that says why, failed, exit 0 - the page reloads no filter - ' . $full['raw']);
$unread = run_script('apply.php', base(), [], ['TEST_THROW_READ' => '1']);
check($unread['code'] === 0 && ($unread['answer']['status'] ?? '') === 'failed' &&
    strpos($unread['answer']['errors'][0] ?? '', 'the configuration cannot be read') !== false,
    'a configuration that cannot be read: the same - ' . $unread['raw']);

$closed = base();
$closed['OPNsense']['captiveportal']['zones']['zone']['disableRules'] = '1';
$noted = run_script('apply.php', $closed);
check(count(pipes_of($noted['config'])) === 0 && strpos($noted['answer']['notes'][0] ?? '', 'Disable firewall rules') !== false,
    'a zone with "Disable firewall rules": no pipe, nothing registered, and why - ' . $noted['raw']);

$off = run_script('apply.php', $first['config'], ['--off']);
check($off['config']['OPNsense']['HotspotPolicy']['general']['enabled'] === '0' && in_array('save', $off['log'], true) &&
    count(pipes_of($off['config'])) === 4, '--off: the plugin switched off and saved, its pipes still there for the cut');

$owners = $first['config'];
$owners['OPNsense']['Firewall']['Filter']['rules']['rule'] = ['@attributes' => ['uuid' => 'r1'],
    'shaper1' => pipes_of($first['config'])[0]['@attributes']['uuid']];
held([10000, 10001, 10002, 10003]);
$removed = run_script('apply.php', $owners, ['--remove']);
check(!isset($removed['config']['OPNsense']['HotspotPolicy']) && array_map(function ($p) {
    return $p['number'];
}, pipes_of($removed['config'])) === ['10000'] && $removed['answer']['removed'] === true &&
    count(preg_grep('/^dnctl pipe 1000[123] delete$/', $removed['log'])) === 3,
    '--remove: every pipe of the plugin\'s out but the one an owner\'s rule names, and the plugin\'s own section gone - ' .
    json_encode($removed['answer']));
check(json_decode(file_get_contents($tmp . '/state/apply.json'), true)['expected'] === [],
    '--remove: no rule of the plugin\'s expected after it');

/* what is saved is the whole configuration, so it is locked before anything of it is read: what another page
   saved in between is still there, and what one saves later waits for this save */
foreach (['Apply' => [], '--off' => ['--off'], '--remove' => ['--remove']] as $what => $args) {
    $both = run_script('apply.php', $what === 'Apply' ? base() : $first['config'], $args, ['TEST_OTHER_SAVES' => '1']);
    $steps = array_values(array_intersect($both['log'], ['lock', 'read', 'save']));
    $ok = ($both['config']['interfaces']['opt9'] ?? null) === ['if' => 'igb9'] && in_array('save', $steps, true);
    check($ok, $what . ': what another page saved after this one began is kept - ' . json_encode($steps));
    $ok = array_slice($steps, 0, 2) === ['lock', 'read'] && count(array_keys($steps, 'lock')) === 1;
    check($ok, $what . ': locked once, before anything is read');
}

/* --- status.php ------------------------------------------------------------------------------------- */

@mkdir($tmp . '/xgs');
held([10000, 10001, 10002, 10003]);
$applied = run_script('apply.php', base());
$labels = json_decode(file_get_contents($tmp . '/state/apply.json'), true)['expected']['0'];
file_put_contents($tmp . '/rules', implode("\n", array_map(function ($l) {
    return 'pass in log quick on igb2 inet from {<__captiveportal_zone_0>} to {!(self)} label "' . $l . '"';
}, $labels)) . "\n");
file_put_contents($tmp . '/state/state.json', json_encode(['applied' => ['0' => $labels], 'at' => 1763640000, 'cut' => 3]));
$status = run_script('status.php', $applied['config'])['answer'];
$p = $status['policies'][0] ?? [];
check($status['status'] === 'ok' && $status['enabled'] === true && $p['state'] === 'in_force' && $p['applied'] === true &&
    $p['clients'] === 3 && $p['zone'] === 'Guests', 'status: the policy in force and applied, its zone\'s three clients - ' .
    json_encode($status));
check($status['xgs'] === ['installed' => true, 'flow_tag' => 'hotspot_limit', 'named' => true] && $status['counts']['limits'] === 1 &&
    $status['counts']['uploads'] === 1 && $status['last']['cut'] === ['at' => 1763640000, 'cut' => 3],
    'status: the tag named in XGS: Settings, one policy with limits and one with an upload limit, the last cut');
/* the self-check: the policies switched off, their rules out of pf - none in force, none waiting for an Apply, the zone's
   clients still counted; the switch not done yet, off or on again: by what pf holds */
$rules = file_get_contents($tmp . '/rules');
$seen = [];
foreach (
    [[['off' => ['policy' => ['since' => 1]]], ''], [['off' => ['policy' => ['since' => 1]], 'due' => ['policy' => 1]], $rules],
        [['off' => [], 'due' => ['policy' => 1]], ''], [['off' => []], $rules]] as list($record, $loaded)
) {
    file_put_contents($tmp . '/state/selfcheck.json', json_encode($record));
    file_put_contents($tmp . '/rules', $loaded);
    $s = run_script('status.php', $applied['config'])['answer'];
    $seen[] = [$s['selfcheck'], $s['policies'][0]['state'], $s['policies'][0]['applied'], $s['counts']['in_force'],
        $s['counts']['pending'], $s['counts']['limits'], $s['counts']['clients']];
}
check($seen === [['off', 'held', true, 0, 0, 0, 3], ['late', 'in_force', true, 1, 0, 1, 3], ['late', 'held', true, 0, 0, 0, 3],
    [null, 'in_force', true, 1, 0, 1, 3]], 'status: the policies switched off by the self-check, the switch due with their rules ' .
    'still in pf, due on again without them, on - said as each is - ' . json_encode($seen));
unlink($tmp . '/state/selfcheck.json');
$saved = $applied['config'];
$saved['OPNsense']['HotspotPolicy']['policies']['policy'][0]['destinations'] = '198.51.100.0/24';
$p = run_script('status.php', $saved)['answer']['policies'][0];
check($p['applied'] === false, 'status: a policy saved and not applied says so');
$hand = $applied['config'];
$hand['OPNsense']['TrafficShaper']['pipes']['pipe'][1]['bandwidth'] = '99';
$s = run_script('status.php', $hand)['answer'];
check($s['counts']['by_hand'] === 1 && $s['policies'][0]['pipes']['down6']['state'] === 'by_hand' &&
    $s['policies'][0]['pipes']['down4']['state'] === 'ok', 'status: a pipe changed by hand named, the others as written');
$untagged = $applied['config'];
$untagged['OPNsense']['XGS']['general']['flow_tag'] = '';
check(run_script('status.php', $untagged)['answer']['xgs']['named'] === false, 'status: the tag not named in XGS: Settings');
@rmdir($tmp . '/xgs');
check(run_script('status.php', $applied['config'])['answer']['xgs']['installed'] === false, 'status: without os-xgs-npu');
$broken = run_script('status.php', $applied['config'], [], ['TEST_THROW_READ' => '1']);
check($broken['code'] === 0 && $broken['answer'] === ['status' => 'failed', 'errors' => ['RuntimeException: the configuration cannot be read']],
    'status: a configuration that cannot be read - one JSON answer that says why, exit 0, for the page\'s card - ' . $broken['raw']);
$zoneoff = $applied['config'];
$zoneoff['OPNsense']['captiveportal']['zones']['zone']['enabled'] = '0';
check(run_script('status.php', $zoneoff)['answer']['policies'][0]['state'] === 'zone_off', 'status: a zone off');

/* inspection: Intrusion Detection as config.xml holds it, Suricata's process through a stand-in pgrep */
file_put_contents($tmp . '/pgrep', "#!/bin/sh\necho \"\$*\" >> \"\$TEST_LOG\"\nexit \${TEST_SURICATA:-1}\n");
chmod($tmp . '/pgrep', 0755);
$pgrep = ['HOTSPOTPOLICY_PGREP' => $tmp . '/pgrep'];
$plain = run_script('status.php', $applied['config'], [], $pgrep);
check($plain['answer']['ids'] === ['enabled' => false, 'mode' => 'pcap', 'ready' => false, 'running' => null] &&
    $plain['answer']['policies'][0]['inspect'] === null && !in_array('-x suricata', $plain['log'], true),
    'status: no policy asks for inspection - Suricata not looked for, nothing said of it');
$looked = $applied['config'];
$looked['OPNsense']['HotspotPolicy']['policies']['policy'][0]['inspect'] = '1';
$waits = run_script('status.php', $looked, [], $pgrep)['answer'];
check($waits['policies'][0]['inspect'] === 'ids_off' && $waits['counts']['inspected'] === 0 && $waits['counts']['inspect_waits'] === 1,
    'status: inspection asked, Intrusion Detection off - the policy waits, and says why');
$looked['OPNsense']['IDS'] = ['general' => ['enabled' => '1', 'mode' => 'divert']];
/* pf still holds the rules without inspection: Intrusion Detection's own Apply reloads no filter */
$run = run_script('status.php', $looked, [], $pgrep + ['TEST_SURICATA' => '0']);
check($run['answer']['policies'][0]['inspect'] === 'pending' && $run['answer']['policies'][0]['applied'] === false &&
    $run['answer']['counts']['inspected'] === 0 && $run['answer']['counts']['inspect_pending'] === 1 &&
    $run['answer']['counts']['inspect_waits'] === 0, 'status: inspection turned on, Divert mode, not applied - pf diverts ' .
    'nothing yet, so not inspected but at the next Apply, said - ' . json_encode($run['answer']['policies'][0]));
/* the rules pf holds after an Apply in Divert mode: the inspected passes - IPv4's, the labels only they have - divert */
$plainLabels = $labels;
$inspectedApply = run_script('apply.php', $looked);
$inspectedLabels = json_decode(file_get_contents($tmp . '/state/apply.json'), true)['expected']['0'];
$diverted = array_values(array_diff($inspectedLabels, $plainLabels));
check(count($diverted) > 0 && count($diverted) < count($inspectedLabels), 'Apply in Divert mode: the IPv4 passes new labels, ' .
    'the IPv6 ones as they were - ' . json_encode([$plainLabels, $inspectedLabels]));
file_put_contents($tmp . '/rules', implode("\n", array_map(function ($l) use ($diverted) {
    return 'pass in log quick on igb2 ' . (in_array($l, $diverted, true) ? 'inet' : 'inet6') .
        ' from {<__captiveportal_zone_0>} to {!(self)} tagged hsp_0_past' .
        (in_array($l, $diverted, true) ? ' divert-to 8000' : '') . ' label "' . $l . '"';
}, $inspectedLabels)) . "\n");
$looked = $inspectedApply['config'];
$run = run_script('status.php', $looked, [], $pgrep + ['TEST_SURICATA' => '0']);
check($run['answer']['policies'][0]['inspect'] === 'on' && $run['answer']['policies'][0]['applied'] === true &&
    $run['answer']['counts']['inspected'] === 1 &&
    $run['answer']['ids'] === ['enabled' => true, 'mode' => 'divert', 'ready' => true, 'running' => true] &&
    in_array('-x suricata', $run['log'], true), 'status: inspected and applied, pf diverting, in Divert mode, Suricata ' .
    'running by its process name - ' . json_encode($run['answer']['policies'][0]));
$run = run_script('status.php', $looked, [], $pgrep + ['TEST_SURICATA' => '1']);
check($run['answer']['ids']['running'] === false, 'status: Suricata not running, said');
$run = run_script('status.php', $looked, [], $pgrep + ['TEST_SURICATA' => '3']);
check($run['answer']['ids']['running'] === null, 'status: pgrep failing - whether Suricata runs not known, never guessed');
$run = run_script('status.php', $looked, [], $pgrep + ['TEST_SURICATA' => '0', 'TEST_PF_RULES' => $tmp . '/no-such-rules']);
check($run['answer']['pf'] === false && $run['answer']['policies'][0]['inspect'] === 'unknown' &&
    $run['answer']['counts']['inspected'] === 0, 'status: pf\'s rules not read - whether the zone is inspected not known, ' .
    'never taken from config.xml');
/* Intrusion Detection turned off, or into another mode, after that Apply: pf still diverts, nothing listens */
foreach (['ids_off' => ['enabled' => '0', 'mode' => 'divert'], 'ids_mode' => ['enabled' => '1', 'mode' => 'netmap']] as $why => $ids) {
    $closed = $looked;
    $closed['OPNsense']['IDS']['general'] = $ids;
    $run = run_script('status.php', $closed, [], $pgrep)['answer'];
    check($run['policies'][0]['inspect'] === 'diverting' && $run['counts']['diverting'] === 1 &&
        $run['counts']['inspected'] === 0 && $run['counts']['inspect_waits'] === 0 && $run['policies'][0]['applied'] === false,
        'status: ' . $why . ' after an Apply in Divert mode - the zone still handed to Suricata, so closed, said and ' .
        'counted, never "waits" - ' . json_encode($run['policies'][0]));
}
$closed['OPNsense']['HotspotPolicy']['policies']['policy'][0]['inspect'] = '0';
$run = run_script('status.php', $closed, [], $pgrep)['answer'];
check($run['policies'][0]['inspect'] === 'diverting' && $run['counts']['diverting'] === 1, 'status: inspection no longer ' .
    'asked, Intrusion Detection in another mode, pf still diverting - closed all the same, said');
file_put_contents($tmp . '/rules', implode("\n", array_map(function ($l) {
    return 'pass in log quick on igb2 inet from {<__captiveportal_zone_0>} to {!(self)} label "' . $l . '"';
}, $plainLabels)) . "\n");
$looked['OPNsense']['IDS']['general']['mode'] = 'netmap';
$note = run_script('apply.php', $looked);
check(($note['answer']['status'] ?? '') === 'ok' && (bool)preg_grep('/^Guests: not inspected yet - Intrusion Detection is not in Divert ' .
    'mode, so its rules hand nothing to Suricata until it is$/', $note['answer']['notes'] ?? []),
    'Apply: a policy whose inspection waits - in force, and its note says why - ' . json_encode($note['answer']['notes'] ?? null));

echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
exit($failed ? 1 : 0);
