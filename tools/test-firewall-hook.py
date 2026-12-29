#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The firewall hook in src/etc/inc/plugins.inc.d/hotspotpolicy.inc against the rule-registering object of
every OPNsense it runs on, with PHP and no OPNsense - os-quota's harness: 26.7 to 26.7.2, 26.7.3 to 26.7.8
and 27.1 as 26.7.8 announces it (27.1 is not out) each name their methods differently, and
registerFilterRule() is in all of them.

What is checked: while the plugin is on, every rule library OPNsense\\HotspotPolicy\\Rules builds is
registered, in its order and at its priority, through registerFilterRule() alone; nothing while it is off or
holds no policy, nor when the library is not there (a hook left behind by a removal that did not finish);
an object that refuses a rule leaves the hook returning, not stopping the reload (os-xgs-npu issue 969); the
hook calls by name only methods every one of them has; an inspected policy's passes registered with
divert-to 8000 while Intrusion Detection is in Divert mode, and as without inspection otherwise. Then what
the registered rules do, by pf's own way of choosing - a packet carrying one tag, the last a matching rule set, a match rule deciding nothing, the first
quick match or else the last match deciding - to a packet from each kind of host to each kind of
destination: a logged-in client of the zone reaches each allowed destination past this firewall through its
pipes, and nothing else past it; what it sends to the firewall itself, inside an allowed network or not, and
to its own segment's multicast, broadcast and link-local addresses - with a list, with any, with a listed
network that holds them - is never decided by the plugin's rules: the owner's rules and core's decide it, as
before the policy; nothing of anyone else's traffic, or of another interface's, is touched.

A refused rule is logged with syslog() as the hook does at run time, so a run of this leaves a
"hotspotpolicy: ..." line in the system log of the machine it runs on.

    python3 tools/test-firewall-hook.py"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', 'hotspotpolicy.inc')
LIBRARY = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'library', 'OPNsense', 'HotspotPolicy', 'Rules.php')

# What OPNsense\Firewall\Plugin offers for registering rules, by release (os-quota's reading of opnsense/core's
# Plugin.php at 26.7, 26.7.3 and 26.7.8; 27.1, not out yet, as 26.7.8 announces it: without its "backwards glue to
# be removed in 27.1").
CORE_26_7 = ['registerAnchor', 'registerFilterRule', 'registerForwardRule', 'registerDNatRule',
             'registerSNatRule', 'registerNptRule', 'registerTable']
CORE_26_7_3 = CORE_26_7 + ['registerDestinationNatRule', 'registerStaticNatRule', 'registerSourceNatRule']
CORE_27_1 = [m for m in CORE_26_7_3 if m not in ('registerForwardRule', 'registerDNatRule', 'registerSNatRule')]

HARNESS = r'''
define('HOTSPOTPOLICY_SELFCHECK_RECORD', '/nonexistent/selfcheck.json');     // no self-check record of this machine
$c = json_decode($argv[3], true);
$config = $c['config'];
if ($c['library']) {
    require $argv[2];
}
$body = '';
foreach ($c['methods'] as $m) {
    $body .= "public function $m(...\$a) { " . ($c['refuse'] === $m ? "throw new RuntimeException('refused'); " : '')
        . "\$this->calls[] = ['$m', \$a]; }\n";
}
eval("class FakePlugin { public \$calls = [];\n$body}");
include $argv[1];
$fw = new FakePlugin();
$out = hotspotpolicy_firewall($fw);
$built = $c['library'] ? \OPNsense\HotspotPolicy\Rules::build(\OPNsense\HotspotPolicy\Rules::read($config))['rules'] : [];
echo json_encode(['same' => $out === $fw, 'calls' => $fw->calls, 'built' => $built]);
'''

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


Z = '11111111-1111-4111-8111-111111111111'
UP4, DOWN4 = 'e4e4e4e4-e4e4-4e4e-8e4e-e4e4e4e4e4e4', 'd4d4d4d4-d4d4-4d4d-8d4d-d4d4d4d4d4d4'
UP6, DOWN6 = 'e6e6e6e6-e6e6-4e6e-8e6e-e6e6e6e6e6e6', 'd6d6d6d6-d6d6-4d6d-8d6d-d6d6d6d6d6d6'


def pipe(uuid, number, mask):
    return {'@attributes': {'uuid': uuid}, 'number': str(number), 'enabled': '1', 'bandwidth': '10', 'bandwidthMetric': 'Mbit',
            'mask': mask, 'origin': 'HotspotPolicy', 'description': 'Hotspot Policy: Guests'}


def config(enabled='1', destinations='198.51.100.0/25,servers,lan', policies=True):
    record = ','.join('%s=%s:0123456789abcdef' % (s, u) for s, u in
                      (('down4', DOWN4), ('down6', DOWN6), ('up4', UP4), ('up6', UP6)))
    policy = {'@attributes': {'uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'}, 'enabled': '1', 'zone': Z,
              'destinations': destinations, 'download': '20', 'upload': '5', 'description': '', 'pipes': record}
    return {
        'interfaces': {'lan': {'if': 'igb1'}, 'opt1': {'if': 'igb2'}},
        'syslog': {},
        'OPNsense': {
            'HotspotPolicy': {'general': {'enabled': enabled, 'tag': 'hotspot_limit'},
                              'policies': {'policy': policy} if policies else ''},
            'captiveportal': {'zones': {'zone': {'@attributes': {'uuid': Z}, 'enabled': '1', 'zoneid': '0',
                                                 'interfaces': 'opt1', 'disableRules': '0', 'description': 'Guests'}}},
            'Firewall': {'Alias': {'aliases': {'alias': {'@attributes': {'uuid': 'x'}, 'name': 'servers', 'type': 'host'}}}},
            'TrafficShaper': {'pipes': {'pipe': [pipe(DOWN4, 10000, 'dst-ip'), pipe(DOWN6, 10001, 'dst-ip6'),
                                                 pipe(UP4, 10002, 'src-ip'), pipe(UP6, 10003, 'src-ip6')]}},
        },
    }


def hook(methods=CORE_26_7_3, conf=None, refuse=None, library=True):
    case = json.dumps({'methods': methods, 'config': conf or config(), 'refuse': refuse, 'library': library})
    out = subprocess.run(['php', '-r', HARNESS, '--', HOOK, LIBRARY, case], capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.startswith('{'):
        return 'php failed: ' + (out.stderr or out.stdout).strip()[:300]
    return json.loads(out.stdout)


if shutil.which('php') is None:
    print('FAIL php is not installed, so the firewall hook cannot be checked')
    sys.exit(1)

for release, methods in (('26.7', CORE_26_7), ('26.7.3 to 26.7.8', CORE_26_7_3), ('27.1 as 26.7.8 announces it', CORE_27_1)):
    got = hook(methods)
    ok = isinstance(got, dict)
    check('OPNsense %s: every rule the library builds registered, in order, at its priority' % release,
          [[c[1][0], c[1][1]] for c in got['calls']] if ok else got, got['built'] if ok else None)
    check('OPNsense %s: through registerFilterRule() alone, and the hook hands back the object' % release,
          (sorted({c[0] for c in got['calls']}), got['same'], len(got['calls']) > 0) if ok else got,
          (['registerFilterRule'], True, True))

looked = config()
looked['OPNsense']['HotspotPolicy']['policies']['policy']['inspect'] = '1'
looked['OPNsense']['IDS'] = {'general': {'enabled': '1', 'mode': 'divert'}}
got = hook(conf=looked)
check('inspected, Intrusion Detection in Divert mode: each IPv4 pass registered with divert-to 8000, no IPv6 pass and '
      'nothing else diverted',
      sorted({(c[1][1]['type'], c[1][1].get('ipprotocol', ''), c[1][1].get('divert-to', '')) for c in got['calls']})
      if isinstance(got, dict) else got,
      [('block', '', ''), ('match', '', ''), ('match', 'inet', ''), ('match', 'inet6', ''), ('pass', 'inet', '8000'),
       ('pass', 'inet6', '')])
looked['OPNsense']['IDS']['general']['mode'] = 'netmap'
got = hook(conf=looked)
check('inspection asked, Intrusion Detection in another mode: the same rules as without it, none diverted',
      [c[1] for c in got['calls']] if isinstance(got, dict) else got, [c[1] for c in hook()['calls']])
check('off: no rule', hook(conf=config(enabled='0'))['calls'], [])
check('no setting at all (a fresh install): no rule', hook(conf={'system': {}})['calls'], [])
check('on, no policy: no rule', hook(conf=config(policies=False))['calls'], [])
got = hook(library=False)
check('the library not there (a removal that did not finish): no rule, the reload not stopped', (got['same'], got['calls']),
      (True, []))
got = hook(refuse='registerFilterRule')
check('a refused rule does not stop the reload', (got['same'], got['calls']) if isinstance(got, dict) else got, (True, []))

with open(HOOK, encoding='utf-8') as f:
    source = f.read()
named = sorted(set(re.findall(r'\$fw->(\w+)\s*\(', source)))
everywhere = sorted(set(CORE_26_7) & set(CORE_26_7_3) & set(CORE_27_1))
check('the hook calls by name only methods every OPNsense has', [m for m in named if m not in everywhere], [])

# --- what the registered rules do, by pf's way of choosing -----------------------------------------------------

TABLE = {'<__captiveportal_zone_0>': {'192.0.2.150', '2001:db8:1::150'}}
SELF = {'192.0.2.1', '192.0.2.129', '2001:db8:1::1', '2001:db8::1'}       # the firewall's own unicast addresses
NETS = {'lan': ['192.0.2.0/25', '2001:db8::/64'], 'opt1': ['192.0.2.128/25', '2001:db8:1::/64']}
ALIASES = {'servers': ['198.51.100.200', '2001:db8:5::10']}
BROADCAST = {'(igb1:broadcast)': {'192.0.2.127'}, '(igb2:broadcast)': {'192.0.2.255'}}    # pf's (device:broadcast)


def inside(address, where):
    ip = ipaddress.ip_address(address)
    for net in where:
        n = ipaddress.ip_network(net, strict=False)
        if n.version == ip.version and ip in n:
            return True
    return False


def one(to, dst):
    if to in (None, 'any'):
        return True
    if to == '(self)':
        return dst in SELF
    if to in TABLE:
        return dst in TABLE[to]
    if to in NETS:
        return inside(dst, NETS[to])
    if to in ALIASES:
        return dst in ALIASES[to]
    if to in BROADCAST:
        return dst in BROADCAST[to]
    return inside(dst, [to])


def destination(rule, dst):
    """Whether a rule's destination takes dst: OPNsense writes a list as a rule an entry (Rule.php's reader()),
    so a list takes what any entry takes."""
    to = rule.get('to')
    hit = any(one(t, dst) for t in to.split(',')) if to else True
    return hit != bool(rule.get('to_not'))


def verdict(rules, interface, src, dst):
    """(what the plugin's rules decide - 'pass', 'block' or 'through' when no quick rule of theirs matches and the
    rules after them decide -, the deciding rule). pf's way: a packet carries one tag, the last a matching rule
    set; a match rule sets its tag and decides nothing; the first quick rule that matches decides, else the
    last that matched."""
    family = 'inet6' if ':' in dst else 'inet'
    tag = None
    last = None
    for rule in rules:
        if rule.get('interface') != interface or rule.get('direction') != 'in':
            continue
        if rule.get('ipprotocol') not in (None, family):
            continue
        source = rule.get('from')
        if source in TABLE and src not in TABLE[source]:
            continue
        if not destination(rule, dst):
            continue
        if rule.get('tagged') is not None and rule['tagged'] != tag:
            continue
        if rule.get('tag'):
            tag = rule['tag']           # sticky, whether or not this rule decides
        if rule.get('type') == 'match':
            continue
        last = rule
        if rule.get('quick'):
            return rule['type'], rule
    return 'through', last


def way_out(rules, received, family, tag):
    """The pipe the state of a packet's way out takes: what the last outbound match rule that takes it sets -
    a match rule decides nothing and its pipe goes to the state whichever rule passes it. Outbound rules see the
    packet after outbound NAT, so they take it by the interface it came in on and the tag it carries, never by
    its source address."""
    pipe = None
    for rule in rules:
        if rule.get('direction') != 'out':
            continue
        if rule.get('type') != 'match' or rule.get('quick') or rule.get('from') or rule.get('interface'):
            return 'not a floating match rule that decides nothing: %s' % rule.get('label')
        if rule.get('ipprotocol') not in (None, family) or rule.get('received-on') != received:
            continue
        if rule.get('tagged') is not None and rule['tagged'] != tag:
            continue
        pipe = rule.get('dn')
    return pipe


built = [c[1][1] for c in hook()['calls']]
CLIENT, CLIENT6, OTHER = '192.0.2.150', '2001:db8:1::150', '192.0.2.160'
cases = [
    ('an allowed network past the firewall', 'opt1', CLIENT, '198.51.100.7', 'pass'),
    ('an allowed alias\'s address', 'opt1', CLIENT, '198.51.100.200', 'pass'),
    ('an allowed alias\'s IPv6 address', 'opt1', CLIENT6, '2001:db8:5::10', 'pass'),
    ('an allowed interface\'s network past the firewall', 'opt1', CLIENT, '192.0.2.20', 'pass'),
    ('an address no destination holds', 'opt1', CLIENT, '198.51.100.150', 'block'),
    ('an IPv6 address no destination holds', 'opt1', CLIENT6, '2001:db8:9::9', 'block'),
    ('the firewall\'s address inside an allowed interface network', 'opt1', CLIENT, '192.0.2.1', 'through'),
    ('the firewall\'s IPv6 address inside an allowed interface network', 'opt1', CLIENT6, '2001:db8::1', 'through'),
    ('the firewall\'s own address on the zone\'s interface', 'opt1', CLIENT, '192.0.2.129', 'through'),
]
for name, interface, src, dst, want in cases:
    got, rule = verdict(built, interface, src, dst)
    check('a logged-in client, %s: %s' % (name, want), got, want)
    if want == 'pass':
        family = 'inet6' if ':' in dst else 'inet'
        check('a logged-in client, %s: the download through its family\'s pipe on the pass, with the tag' % name,
              (rule.get('shaper1'), rule.get('shaper2'), rule.get('dn'), rule.get('tag'), rule.get('ipprotocol')),
              (None, None, 'dnpipe (0, %d)' % (10001 if family == 'inet6' else 10000), '"hotspot_limit"', family))
        check('a logged-in client, %s: the upload through its family\'s pipe on the way out' % name,
              way_out(built, interface, family, rule.get('tag')), 'dnpipe %d' % (10003 if family == 'inet6' else 10002))
for name, interface, src, dst in (('a host not logged in, to an allowed network', 'opt1', OTHER, '198.51.100.7'),
                                  ('a host not logged in, to anywhere else', 'opt1', OTHER, '198.51.100.150'),
                                  ('a client\'s address on another interface', 'lan', CLIENT, '198.51.100.150')):
    check('%s: not touched by the plugin\'s rules' % name, verdict(built, interface, src, dst), ('through', None))
check('the way out: what carries no tag of the plugin\'s, or came in on another interface, through no pipe',
      [way_out(built, 'opt1', 'inet', None), way_out(built, 'lan', 'inet', '"hotspot_limit"'),
       way_out(built, 'opt1', 'inet6', '"other"')], [None, None, None])

anyrules = [c[1][1] for c in hook(conf=config(destinations='any'))['calls']]
check('any: a logged-in client reaches past the firewall, IPv4 and IPv6', [verdict(anyrules, 'opt1', s, d)[0] for s, d in
      ((CLIENT, '198.51.100.150'), (CLIENT6, '2001:db8:9::9'))], ['pass', 'pass'])
check('any: what it sends to the firewall itself is not the plugin\'s to decide', [verdict(anyrules, 'opt1', s, d) for s, d in
      ((CLIENT, '192.0.2.129'), (CLIENT6, '2001:db8:1::1'))], [('through', None), ('through', None)])

# the zone's own segment - what the firewall's own services receive there (an mDNS repeater, a UDP broadcast
# relay, miniupnpd's SSDP, an IGMP proxy) - is never past it: the owner's rules decide it, with a list, with any,
# and with a listed network that holds it
SEGMENT = (('mDNS', CLIENT, '224.0.0.251'), ('SSDP', CLIENT, '239.255.255.250'), ('IGMP', CLIENT, '224.0.0.22'),
           ('the limited broadcast', CLIENT, '255.255.255.255'), ('the zone\'s subnet broadcast', CLIENT, '192.0.2.255'),
           ('an IPv4 link-local address', CLIENT, '169.254.1.1'), ('mDNS over IPv6', CLIENT6, 'ff02::fb'),
           ('an IPv6 link-local address', CLIENT6, 'fe80::9'))
wide = [c[1][1] for c in hook(conf=config(destinations='224.0.0.0/4,ff00::/8,198.51.100.0/25'))['calls']]
for what, rules in (('a list', built), ('any', anyrules), ('a list naming 224.0.0.0/4 and ff00::/8', wide)):
    check('%s: a logged-in client\'s multicast, broadcast and link-local packets not the plugin\'s to decide' % what,
          [(name, verdict(rules, 'opt1', s, d)) for name, s, d in SEGMENT], [(name, ('through', None)) for name, _s, _d in SEGMENT])
check('a list naming 224.0.0.0/4 and ff00::/8: the rest of it still passed, anything else past the firewall blocked',
      [verdict(wide, 'opt1', CLIENT, d)[0] for d in ('198.51.100.7', '198.51.100.150')], ['pass', 'block'])

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
