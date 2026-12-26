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
"""Hotspot Policy's own self-check (src/opnsense/scripts/hotspotpolicy/selfcheck.py) and what its safe mode
switches off, with stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - the policies' rules and the dry run's samples as opnsense/core 26.7's own Firewall classes wrote them
    (tools/fixtures/selfcheck-rules-26.7.json): the common judgement and judge_rules() find nothing wrong -
    no safe mode on a sound firewall - and a pipe or a divert-to dropped is found;
  - states-read, a warning, on pf's states as OPNsense 26.7 prints them (tools/fixtures/states-26.7.txt), on states
    without an id, an origif or a rule's label, and on those of a redirect's own rule, which has none;
  - only the class the rules are registered with is a condition of theirs, what an Apply alone uses is not;
  - in use while the plugin is on, and not told where the configuration cannot be read; switch() reloads the
    filter, and one that was not done is an error; residue() a rule left;
  - cut.py cuts nothing while the policies are off;
  - with PHP: the hook registers no rule while they are off, its rules with the record not read, and keeps
    what it caught for the dry run.

    python3 tools/test-selfcheck.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'hotspotpolicy'))
import cut                                                               # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='hotspotpolicy-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


# ----------------------------------------------------------- the rules as OPNsense 26.7 writes them
with open(os.path.join(ROOT, 'tools', 'fixtures', 'selfcheck-rules-26.7.json'), encoding='utf-8') as handle:
    RENDERED = json.load(handle)['rules']
bad = [(r['conf'].get('descr'), core.judge(r)) for r in RENDERED if core.judge(r)]
ok(not bad, 'every rule of the policies and every sample, as core 26.7 writes it, passes the judgement (%d) %s' % (len(RENDERED), bad[:2]))
ok(selfcheck.judge_rules(RENDERED, {}) == [], 'and judge_rules(): their pipes and divert-to are written')
ok(any(r['conf'].get('dn') for r in RENDERED) and any(r['conf'].get('divert-to') for r in RENDERED),
   'the fixture holds rules with a pipe and with a divert-to')
piped = next(r for r in RENDERED if r['conf'].get('dn'))
lost = dict(piped, text=piped['text'].replace(piped['conf']['dn'], ''))
ok(any('pipe' in p for p in selfcheck.judge_rules([lost], {})), 'a pipe OPNsense dropped - the limit gone - fails')
diverted = next(r for r in RENDERED if r['conf'].get('divert-to'))
lost = dict(diverted, text=diverted['text'].replace('divert-to', 'route-to'))
ok(any('divert-to' in p for p in selfcheck.judge_rules([lost], {})), 'a divert-to dropped - the inspection gone - fails')
listed = [r for r in RENDERED if len([x for x in r['text'].splitlines() if x and not x.startswith('#')]) > 1]
ok(listed, 'a rule of a list written a line an entry is among them (%d)' % len(listed))

# ----------------------------------------------------------------------------------- states-read
with open(os.path.join(ROOT, 'tools', 'fixtures', 'states-26.7.txt'), encoding='utf-8') as handle:
    STATES = handle.read()
core.pf_states_text = lambda limit=core.STATE_LINES: STATES
ok(selfcheck.states_read() == '', 'pf\'s states as 26.7 prints them are read as the cut reads them')
core.pf_states_text = lambda limit=core.STATE_LINES: STATES.replace(' <- ', ' <= ', 1)
ok('not understood' in selfcheck.states_read(), 'a state whose first line the cut cannot read fails')
core.pf_states_text = lambda limit=core.STATE_LINES: '\n'.join(l for l in STATES.splitlines() if 'creatorid' not in l) + '\n'
ok('an id' in selfcheck.states_read(), 'states without an id fail')
core.pf_states_text = lambda limit=core.STATE_LINES: '\n'.join(l for l in STATES.splitlines() if 'origif' not in l) + '\n'
ok('origif' in selfcheck.states_read(), 'states without the interface they were made on fail')
core.pf_states_text = lambda limit=core.STATE_LINES: STATES.replace(', rlabel ', ', label ')
ok('rlabel' in selfcheck.states_read(), 'states without their rule\'s label fail')
REDIRECTED = ('all tcp 192.0.2.1:5140 (192.0.2.1:514) <- 192.0.2.2:53152       ESTABLISHED:ESTABLISHED\n'
              '   [3376892468 + 28800] wscale 7  [2332743853 + 65664] wscale 7\n'
              '   age 09:24:13, expires in 23:59:09, 570:569 pkts, 30308:29596 bytes, rule 2\n'
              '   id: 24eb2e6b00000000 creatorid: b9df8e51\n'
              '   origif: oxmgmt0\n')
core.pf_states_text = lambda limit=core.STATE_LINES: REDIRECTED
ok(selfcheck.states_read() == '', 'the only state a redirect\'s own, whose rule has no label: nothing to say of labels')
core.pf_states_text = lambda limit=core.STATE_LINES: REDIRECTED + STATES.replace(', rlabel ', ', label ')
ok('rlabel' in selfcheck.states_read(), 'beside states of rules that have one and do not show it: said')
core.pf_states_text = lambda limit=core.STATE_LINES: None
ok(selfcheck.states_read() == 'pfctl could not be run', 'pfctl not run: failed')
ok({cid: part for cid, part, _f, _e in core.CHECKS} == {'states-read': None}, 'states-read is of no part: a warning')
with open(os.path.join(ROOT, 'selfcheck.json'), encoding='utf-8') as handle:
    ok(json.load(handle)['contract'] == {'classes:OPNsense\\Firewall\\Plugin': 'policy',
                                         'classes:OPNsense\\TrafficShaper\\TrafficShaper': 'policy', 'templates:*': 'policy'},
       'what the rules in place rest on, their pipes among it, switches the policies off')
rests = {(line['section'], line['entry']) for line in core.data()['opnsense'] if line['part'] == 'policy'}
ok({('templates', 'OPNsense/Shaper'), ('templates', 'OPNsense/IPFW'), ('classes', 'OPNsense\\TrafficShaper\\TrafficShaper')} <= rests
   and not [entry for section, entry in rests if section == 'configd'], 'what an Apply alone uses switches no policy off (%s)' % sorted(rests))

# ------------------------------------------------------------------------- in use, switch, residue
config = os.path.join(WORK, 'config.xml')
for on in ('1', '0'):
    with open(config, 'w') as h:
        h.write('<opnsense><OPNsense><HotspotPolicy><general><enabled>%s</enabled></general></HotspotPolicy></OPNsense></opnsense>' % on)
    core.CONFIG = config
    ok(selfcheck.in_use() == {'policy': on == '1'}, 'in use exactly while the plugin is on (%s)' % on)
with open(config, 'w') as h:
    h.write('<opnsense><OPNsense>')
try:
    told = selfcheck.in_use()
except core.Unlooked as e:
    told = str(e)
ok('cannot be read' in told, 'a configuration cut short: not told, and not taken for off')
ran, answer = [], ['OK\n']
core.run = lambda argv, timeout=60, **kw: ran.append(argv) or subprocess.CompletedProcess(argv, 0, answer[0], '')
core.RULES = core.RULES_ERROR = os.path.join(WORK, 'none')
selfcheck.switch('policy', True)
ok(ran == [[core.CONFIGCTL, '-w', str(core.CONFIGD_WAIT), 'filter', 'reload', 'skip_alias']], 'switch(): the filter reloaded')
answer[0], core.TRY_AGAIN = 'Error (1)\n', 0
del ran[:]
try:
    said = selfcheck.switch('policy', False)
except RuntimeError as e:
    said = str(e)
ok(len(ran) == core.TRIES and 'filter reload skip_alias: Error (1)' in str(said), 'a reload that was not done: tried again, then an error')
core.rules_debug_has = lambda marker, path=None: marker == '# Hotspot Policy: '
ok(selfcheck.residue('policy'), 'a rule left in the ruleset is a residue')
core.rules_debug_has = lambda marker, path=None: False
ok(not selfcheck.residue('policy'), 'none left: none')

# ---------------------------------------------------------------------------------- cut.py, off
record = os.path.join(WORK, 'selfcheck.json')
with open(record, 'w') as h:
    json.dump({'off': {'policy': {'since': 1}}}, h)
os.environ['SELFCHECK_RECORD'] = record
called = []
cut.cut = lambda everything: called.append(everything) or {'status': 'ok', 'cut': 3}
printed = []
cut.print = lambda *a, **k: printed.append(a[0])
cut.main(['cut.py', '--all'])
ok(called == [] and json.loads(printed[-1])['cut'] == 0, 'cut.py cuts nothing while the policies are off')
os.environ['SELFCHECK_RECORD'] = ''
cut.main(['cut.py'])
ok(called == [False] and json.loads(printed[-1])['cut'] == 3, 'back on, it cuts')
del cut.print

# ------------------------------------------------------------------------- PHP: the hook in safe mode
PHP = shutil.which('php')
if PHP is None:
    ok(True, 'no php here: the hook is not run')
else:
    harness = os.path.join(WORK, 'hook.php')
    with open(harness, 'w') as h:
        h.write(r'''<?php
namespace OPNsense\Firewall { class Alias { public $aliases; public function __construct() {
  $this->aliases = (object)['alias' => new class { public function iterateItems() { yield from []; } }]; } } }
namespace OPNsense\TrafficShaper { class TrafficShaper { public function fetchAllTargets() { return []; } } }
namespace {
define('HOTSPOTPOLICY_SELFCHECK_RECORD', $argv[2]);
require $argv[3];
$z = '11111111-1111-4111-8111-111111111111';
$config = ['interfaces' => ['lan' => ['if' => 'igb1'], 'opt1' => ['if' => 'igb2']],
  'OPNsense' => ['HotspotPolicy' => ['general' => ['enabled' => '1', 'tag' => 'hotspot_limit'], 'policies' => ['policy' => [
    '@attributes' => ['uuid' => 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'], 'enabled' => '1', 'zone' => $z,
    'destinations' => '198.51.100.0/25', 'download' => '', 'upload' => '', 'pipes' => '', 'inspect' => '0']]],
  'captiveportal' => ['zones' => ['zone' => ['@attributes' => ['uuid' => $z], 'enabled' => '1', 'zoneid' => '0',
    'interfaces' => 'opt1', 'disableRules' => '0', 'description' => 'Guests']]]]];
require $argv[1];
$fw = new class { public $n = 0; public $refuse = false;
  public function registerFilterRule($p, $c) { if ($this->refuse) { throw new \Exception('refused'); } $this->n++; } };
$fw->refuse = ($argv[4] ?? '') === 'refuse';
hotspotpolicy_firewall($fw);
echo json_encode([$fw->n, $GLOBALS['hotspotpolicy_selfcheck_error'] ?? null]);
}
''')
    hook = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', 'hotspotpolicy.inc')
    rules = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'library', 'OPNsense', 'HotspotPolicy', 'Rules.php')

    def hook_run(rec, *extra):
        out = subprocess.run([PHP, harness, hook, rec, rules] + list(extra), capture_output=True, text=True)
        try:
            return json.loads(out.stdout)
        except ValueError:
            return out.stdout + out.stderr

    with open(record, 'w') as h:
        json.dump({'off': {'policy': {'since': 1}}}, h)
    ok(hook_run(record) == [0, None], 'the hook registers no rule while the policies are off')
    got = hook_run('')
    ok(isinstance(got, list) and got[0] > 3 and got[1] is None, 'with the record not read it registers the zone\'s rules (%s)' % (got,))
    ok(hook_run('', 'refuse') == [0, 'refused'], 'what it catches it keeps for the dry run')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
