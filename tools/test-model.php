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
 * The plugin's model (models/OPNsense/HotspotPolicy/HotspotPolicy.php), run as a Save runs it, with
 * stand-ins for what it reaches of OPNsense: BaseModel, whose fields' own checks give nothing here, as for
 * valid entries, each field telling whether it was changed; Message; and the configuration, which gives
 * the aliases and interfaces the destinations are judged against, as the hook reads them.
 *
 * What is checked: a policy as it should be passes; each refused destination told on the field, with the
 * entry in what it says - the firewall itself, an interface's address of it, a /0 network, a port alias,
 * a name that is none; a list's faults - any beside another, one twice, more than 50; a limit past its
 * bounds; a second policy for a zone told on its zone, wherever the one changed stands in the list, its zone
 * or its switch changed; a policy not changed not judged again, unless the
 * whole model is (an alias taken away later must not keep another policy from being saved); and the
 * model's own XML in step with what library Rules reads - its mount, its fields, its defaults (off, the tag
 * hotspot_limit, inspection off), the masks of the tag and the limits.
 *
 *   php tools/test-model.php
 */

namespace OPNsense\Base\Messages {
    class Message
    {
        private $message;
        private $field;

        public function __construct($message, $field = '')
        {
            $this->message = $message;
            $this->field = $field;
        }

        public function getMessage()
        {
            return $this->message;
        }

        public function getField()
        {
            return $this->field;
        }
    }
}

namespace OPNsense\Core {
    class Config
    {
        public static $config = [];

        public static function getInstance()
        {
            return new self();
        }

        public function toArray()
        {
            return self::$config;
        }
    }
}

namespace OPNsense\Base {
    class Messages implements \IteratorAggregate
    {
        public $all = [];

        public function appendMessage($message)
        {
            $this->all[] = $message;
        }

        public function getIterator(): \Iterator
        {
            return new \ArrayIterator($this->all);
        }
    }

    class Field
    {
        private $value;
        private $changed;

        public function __construct($value, $changed)
        {
            $this->value = (string)$value;
            $this->changed = $changed;
        }

        public function isFieldChanged()
        {
            return $this->changed;
        }

        public function __toString()
        {
            return $this->value;
        }
    }

    class Rows
    {
        private $rows;

        public function __construct($rows)
        {
            $this->rows = $rows;
        }

        public function iterateItems()
        {
            foreach ($this->rows as $uuid => $row) {
                $fields = [];
                $changed = $row['changed'] ?? true;
                unset($row['changed']);
                foreach ($row as $name => $value) {
                    $fields[$name] = new Field($value, is_array($changed) ? in_array($name, $changed, true) : $changed);
                }
                yield $uuid => (object)$fields;
            }
        }
    }

    abstract class BaseModel
    {
        public static $rows = [];
        public $policies;

        public function __construct()
        {
            $this->policies = (object)['policy' => new Rows(self::$rows)];
        }

        public function performValidation($validateFullModel = false)
        {
            return new Messages();
        }
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    $root = dirname(__DIR__);
    require $root . '/src/opnsense/mvc/app/library/OPNsense/HotspotPolicy/Rules.php';
    require $root . '/src/opnsense/mvc/app/models/OPNsense/HotspotPolicy/HotspotPolicy.php';

    use OPNsense\Base\BaseModel;
    use OPNsense\Core\Config;
    use OPNsense\HotspotPolicy\HotspotPolicy;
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

    Config::$config = [
        'interfaces' => ['lan' => ['ipaddr' => '192.0.2.1'], 'opt1' => []],
        'OPNsense' => ['Firewall' => ['Alias' => ['aliases' => ['alias' => [
            ['name' => 'servers', 'type' => 'network'], ['name' => 'webports', 'type' => 'port']]]]]],
    ];

    function row($change = [])
    {
        return array_merge(['enabled' => '1', 'zone' => 'Z1', 'destinations' => '198.51.100.0/24,servers,lan',
            'download' => '20', 'upload' => '2.5', 'description' => '', 'pipes' => ''], $change);
    }

    function told(array $rows, $full = false)
    {
        BaseModel::$rows = $rows;
        $out = [];
        foreach ((new HotspotPolicy())->performValidation($full) as $message) {
            $out[] = [$message->getField(), $message->getMessage()];
        }
        return $out;
    }

    check(told(['u1' => row()]) === [], 'a policy as it should be: nothing said');
    check(told(['u1' => row(['destinations' => 'any', 'download' => '', 'upload' => ''])]) === [],
        'any alone, no limit: nothing said');
    $got = told(['u1' => row(['destinations' => '(self),lanip,0.0.0.0/0,webports,nosuch,lan'])]);
    check($got === [
        ['policies.policy.u1.destinations', '(self) is an address of this firewall: what a zone\'s clients reach on the firewall itself stays as your own rules make it.'],
        ['policies.policy.u1.destinations', 'lanip is an address of this firewall: what a zone\'s clients reach on the firewall itself stays as your own rules make it.'],
        ['policies.policy.u1.destinations', '0.0.0.0/0 is every address: any is everywhere past this firewall.'],
        ['policies.policy.u1.destinations', 'webports is an alias of ports, not of addresses.'],
        ['policies.policy.u1.destinations', 'nosuch is not an address, a network, an interface\'s network or an alias.'],
    ], 'each refused destination told on Destinations, by name, why - got ' . json_encode($got));
    check(told(['u1' => row(['destinations' => '192.0.2.1,lan'])]) === [['policies.policy.u1.destinations',
        '192.0.2.1 is an address of this firewall: what a zone\'s clients reach on the firewall itself stays as your own rules make it.']],
        'the firewall\'s own address typed: told, as lanip is');
    check(told(['u1' => row(['destinations' => 'any,lan'])]) ===
        [['policies.policy.u1.destinations', 'any stands alone: it holds every other destination past this firewall.']],
        'any beside another destination: told');
    check(told(['u1' => row(['destinations' => 'lan,lan'])]) === [['policies.policy.u1.destinations', 'A destination is listed twice.']],
        'a destination twice: told');
    check(told(['u1' => row(['destinations' => implode(',', array_map(function ($i) {
        return '198.51.100.' . $i;
    }, range(1, 51)))])]) === [['policies.policy.u1.destinations', 'At most 50 destinations.']], 'more than 50 destinations: told');
    $limit = 'Mbit/s per client, from 0.1 to 4000, or empty for no limit.';
    check(told(['u1' => row(['download' => '0.05', 'upload' => '4001'])]) === [['policies.policy.u1.download', $limit],
        ['policies.policy.u1.upload', $limit]], 'limits past their bounds: each told on its own field');
    $twice = 'This zone has a policy already.';
    check(told(['u1' => row(['changed' => false]), 'u2' => row(['destinations' => 'any'])]) ===
        [['policies.policy.u2.zone', $twice]], 'a second policy for a zone: told on its zone');
    check(told(['u1' => row(['changed' => ['zone']]), 'u2' => row(['changed' => false])]) === [['policies.policy.u1.zone', $twice]],
        'a policy higher in the list moved to the zone of one below it: told, though it comes first - the hook would give '
        . 'it the zone and take it from the other with no word');
    check(told(['u1' => row(['changed' => false]), 'u2' => row(['enabled' => '1', 'changed' => ['enabled']]),
        'u3' => row(['zone' => 'Z2', 'changed' => false])]) === [['policies.policy.u2.zone', $twice]],
        'a policy switched on in a zone another has: told; a policy of another zone not');
    check(told(['u1' => row(), 'u2' => row(['changed' => false])], true) === [['policies.policy.u2.zone', $twice]],
        'the whole model judged: every policy after a zone\'s first told');
    check(told(['u1' => row(), 'u2' => row(['zone' => 'Z2'])]) === [], 'two zones, a policy each: nothing said');
    $stale = ['u1' => row(['destinations' => 'gone_alias', 'changed' => false]), 'u2' => row(['zone' => 'Z2'])];
    check(told($stale) === [], 'a policy not changed is not judged again: one whose alias was taken away later does not keep '
        . 'another from being saved');
    check(told($stale, true) === [['policies.policy.u1.destinations',
        'gone_alias is not an address, a network, an interface\'s network or an alias.']], 'the whole model judged: it is told');
    check(told(['u1' => row(['changed' => false]), 'u2' => row(['changed' => ['description']])]) === [],
        'a second policy for a zone, neither zone changed: not told again at another save');

    /* the model's XML, in step with library Rules */
    $xml = file_get_contents($root . '/src/opnsense/mvc/app/models/OPNsense/HotspotPolicy/HotspotPolicy.xml');
    check(strpos($xml, '<mount>//OPNsense/HotspotPolicy</mount>') !== false, 'the model\'s mount: where Rules::read() looks');
    preg_match_all('/<([a-z_]+) type="(?!ArrayField)[A-Za-z]+Field"/', $xml, $m);
    check($m[1] === ['enabled', 'tag', 'enabled', 'zone', 'destinations', 'download', 'upload', 'inspect', 'description',
        'pipes'],
        'the model\'s fields: the ones Rules::read() takes, by those names - got ' . implode(',', $m[1]));
    check((bool)preg_match('#<enabled type="BooleanField">\s*<Required>Y</Required>\s*<Default>0</Default>#', $xml),
        'off by default');
    check((bool)preg_match('#<inspect type="BooleanField">\s*<Required>Y</Required>\s*<Default>0</Default>#', $xml),
        'inspection off by default: an IPS that is not running drops what is handed to it');
    check((bool)preg_match('#<tag type="TextField">\s*<Required>N</Required>\s*<Default>hotspot_limit</Default>#', $xml) &&
        preg_match(Rules::TAG, 'hotspot_limit'), 'the tag hotspot_limit by default, one the rules write');
    preg_match('#<tag type="TextField">.*?<Mask>(.*?)</Mask>#s', $xml, $tagmask);
    $tags = ['hotspot_limit', 'a', 'A.b-c_9', str_repeat('a', 63), '', str_repeat('a', 64), '1abc', '-x', 'a b', 'a,b'];
    check(array_map(function ($t) use ($tagmask) {
        return (bool)preg_match($tagmask[1], $t);
    }, $tags) === array_map(function ($t) {
        return $t === '' || (bool)preg_match(Rules::TAG, $t);
    }, $tags), 'the tag\'s mask takes what the rules write, and empty');
    preg_match('#<download type="TextField">.*?<Mask>(.*?)</Mask>#s', $xml, $limitmask);
    $limits = ['', '10', '0.5', '4000', '12.125', '1.2345', 'a', '10000', '-1', '1.'];
    check(array_map(function ($t) use ($limitmask) {
        return (bool)preg_match($limitmask[1], $t);
    }, $limits) === [true, true, true, true, true, false, false, false, false, false],
        'the limits\' mask: Mbit/s with up to three decimals, or empty; its range is Rules\'');
    check(strpos($xml, '<source>OPNsense.CaptivePortal.CaptivePortal</source>') !== false &&
        strpos($xml, '<items>zones.zone</items>') !== false, 'a policy\'s zone: one of Services: Captive Portal\'s zones');

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
