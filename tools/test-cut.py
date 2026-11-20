#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
"""scripts/hotspotpolicy/cut.py, the cut at Apply (settled point nq9), run as configd runs it with stand-ins
for what only a firewall has: pfctl and ifconfig as small shell scripts answering from this test's files and
writing down how they were called (`pfctl -vvs state` from tools/fixtures/states-26.7.txt, as OPNsense 26.7
prints it, every address a documentation one), and os-xgs-npu's hwdrop.py as a module of this test's that
writes down what it was asked.

What is checked: pf's states read as connections - their two ends, who made them, every state's id and label;
the firewall's own addresses read from ifconfig; then the cut - a connection one of the plugin's passes made
whose label no rule has now cut, by its label; one of a zone's clients past the firewall that the zone's rules
did not make cut, by id, only when the zone's rules changed since the last cut; never a connection to the
firewall itself, to a broadcast or multicast address, nor anyone else's; a connection the plugin's current
rules made kept. With os-xgs-npu, in hardware first and handed back after, each connection by both its ends;
a hardware step past its deadline left there and the pf cut done all the same; without hwdrop.py the pf cut
alone. The wait for pf to hold the new rules, and the cut done all the same when it does not come. The
removal's --all: every connection of the plugin's rules. Nothing to go by, or no states to read: said, nothing
cut. Always one JSON answer and exit 0.

    python3 tools/test-cut.py"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CUT = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'hotspotpolicy', 'cut.py')
STATES = os.path.join(ROOT, 'tools', 'fixtures', 'states-26.7.txt')
IFCONFIG = os.path.join(ROOT, 'tools', 'fixtures', 'ifconfig-26.7.txt')

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


CURRENT = ['hsp-0-aaaaaaaaaaaa', 'hsp-0-cccccccccccc']     # the zone's passes now
OLD = 'hsp-0-0123456789ab'                                  # an IPv4 pass that has gone
OLD6 = 'hsp-0-bbbbbbbbbbbb'                                 # an IPv6 one

PFCTL = r'''#!/bin/sh
echo "pfctl $*" >> "$T/calls"
case "$*" in
"-sr")
    n=$(cat "$T/looks" 2>/dev/null || echo 0); echo $((n + 1)) > "$T/looks"
    if [ "$n" -lt "$(cat "$T/settle" 2>/dev/null || echo 0)" ]; then cat "$T/rules-old"; else cat "$T/rules-new"; fi ;;
"-vvs state") [ -f "$T/nostates" ] && exit 1; cat "$T/states" ;;
"-t __captiveportal_zone_0 -T show") printf '   192.0.2.150\n   192.0.2.151\n   2001:db8:1::150\n' ;;
"-k label -k "*) echo "killed 1 states" >&2 ;;
"-k id -k "*) echo "killed 1 states" >&2 ;;
*) exit 1 ;;
esac
'''

HWDROP = r'''
import json, os, time
LOG = os.path.join(os.environ['T'], 'hw')
def address(text):
    return text
def _log(what, n):
    with open(LOG, 'a') as f:
        f.write(json.dumps([what, n]) + '\n')
def drop_ends(groups):
    time.sleep(float(os.environ.get('HW_SLOW', '0')))
    ends = sorted(sorted('%s %s' % e for e in g) for _p, g in groups)
    _log('drop', ends)
    return len(groups)
def release(match):
    flows = [{'src': '198.51.100.7', 'sport': 443, 'dst': '192.0.2.150', 'dport': 50100, 'protocol': 'tcp'},
             {'src': '198.51.100.200', 'sport': 443, 'dst': '192.0.2.151', 'dport': 50200, 'protocol': 'tcp'}]
    back = [f['dst'] for f in flows if match(f)]
    _log('release', back)
    return len(back)
'''


def setup(tmp, hwdrop=True):
    for name in ('calls', 'hw', 'looks', 'settle', 'nostates'):
        try:
            os.remove(os.path.join(tmp, name))
        except OSError:
            pass
    with open(os.path.join(tmp, 'pfctl'), 'w', newline='\n') as f:
        f.write(PFCTL)
    os.chmod(os.path.join(tmp, 'pfctl'), 0o755)
    with open(os.path.join(tmp, 'ifconfig'), 'w', newline='\n') as f:
        f.write('#!/bin/sh\n[ -f "$T/noif" ] && exit 1\ncat "%s"\n' % IFCONFIG)
    os.chmod(os.path.join(tmp, 'ifconfig'), 0o755)
    shutil.copyfile(STATES, os.path.join(tmp, 'states'))
    with open(os.path.join(tmp, 'rules-new'), 'w') as f:
        f.write(''.join('pass in quick on igb2 inet from {<__captiveportal_zone_0>} to {!(self)} label "%s"\n' % l
                        for l in CURRENT))
    with open(os.path.join(tmp, 'rules-old'), 'w') as f:
        f.write('pass in quick on igb2 inet from {<__captiveportal_zone_0>} to {!(self)} label "%s"\n' % OLD)
    path = os.path.join(tmp, 'hwdrop.py')
    if hwdrop:
        with open(path, 'w') as f:
            f.write(HWDROP)
    elif os.path.exists(path):
        os.remove(path)
    os.makedirs(os.path.join(tmp, 'state'), exist_ok=True)


def plan(tmp, expected=None, before=None, applied=None):
    with open(os.path.join(tmp, 'state', 'apply.json'), 'w') as f:
        json.dump({'at': 1763640000, 'expected': {'0': CURRENT} if expected is None else expected,
                   'before': {'0': [OLD, CURRENT[0]]} if before is None else before}, f)
    state = os.path.join(tmp, 'state', 'state.json')
    if applied is None:
        if os.path.exists(state):
            os.remove(state)
    else:
        with open(state, 'w') as f:
            json.dump({'applied': applied}, f)


def run(tmp, *args, env=None):
    environ = dict(os.environ, T=tmp, HOTSPOTPOLICY_STATE=os.path.join(tmp, 'state'),
                   HOTSPOTPOLICY_PFCTL=os.path.join(tmp, 'pfctl'), HOTSPOTPOLICY_IFCONFIG=os.path.join(tmp, 'ifconfig'),
                   HOTSPOTPOLICY_HWDROP=os.path.join(tmp, 'hwdrop.py'), HOTSPOTPOLICY_SLEEP='0',
                   PYTHONDONTWRITEBYTECODE='1')
    environ.update(env or {})
    done = subprocess.run([sys.executable, CUT] + list(args), env=environ, capture_output=True, text=True, timeout=120)
    try:
        answer = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        answer = {'raw': done.stdout + done.stderr}
    calls = open(os.path.join(tmp, 'calls')).read().splitlines() if os.path.exists(os.path.join(tmp, 'calls')) else []
    hw = [json.loads(l) for l in open(os.path.join(tmp, 'hw'))] if os.path.exists(os.path.join(tmp, 'hw')) else []
    return done.returncode, answer, calls, hw


def kills(calls):
    return sorted(c[len('pfctl -k '):] for c in calls if c.startswith('pfctl -k '))


# --- the reading, in-process -------------------------------------------------------------------------------

spec = importlib.util.spec_from_file_location('cut', CUT)
cut = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cut)

with open(STATES) as f:
    conns = cut.states(f.read())
first = conns['tcp 192.0.2.150:50100 198.51.100.7:443']
check('a routed connection: one, from both its states - who made it, its far end, both ids, both labels',
      (first['initiator'], first['responder'], first['ids'], sorted(first['labels'])),
      ('192.0.2.150', '198.51.100.7', ['2ef2fe6a00000001/44128282', '2ef2fe6a00000002/44128282'],
       ['27a06fcfb381bfe16761574956bd6c9f', OLD]))
check('a connection\'s ends as hwdrop compares them, translated ones among them', sorted(first['ends']),
      [('192.0.2.150', 50100), ('198.51.100.1', 61000), ('198.51.100.7', 443)])
six = conns['tcp 2001:db8:1::150[50400] 2001:db8:5::10[443]']
check('an IPv6 connection: its ends address[port]', (six['initiator'], six['responder'], sorted(six['ends'])),
      ('2001:db8:1::150', '2001:db8:5::10', [('2001:db8:1::150', 50400), ('2001:db8:5::10', 443)]))
check('every connection of the fixture read', len(conns), 9)
own = set()
with open(IFCONFIG) as f:
    for words in (l.split() for l in f):
        if len(words) > 1 and words[0] in ('inet', 'inet6'):
            own.add(words[1].split('%')[0])
check('past this firewall: an address beyond it yes; its own, a broadcast, a multicast, a link-local one no',
      [cut.past_this_firewall(a, own) for a in ('198.51.100.7', '2001:db8:5::10', '192.0.2.129', '255.255.255.255',
                                                 '224.0.0.251', 'ff02::fb', 'fe80::9', '2001:db8:1::1', 'nonsense')],
      [True, True, False, False, False, False, False, False, False])

# --- the cut ------------------------------------------------------------------------------------------------

tmp = tempfile.mkdtemp(prefix='hsp-cut-')
try:
    setup(tmp)
    plan(tmp, applied={'0': [OLD, OLD6]})
    code, answer, calls, hw = run(tmp)
    check('the zone\'s rules changed: one JSON answer, exit 0, ok', (code, answer.get('status')), (0, 'ok'))
    check('cut: the two connections whose pass has gone, and the zone client\'s one its rules did not make',
          (answer['cut'], answer['zone_wide'], answer['zones']), (3, 1, ['0']))
    check('the plugin\'s own by label - what the states name and what pf held before - the other by its id',
          kills(calls), ['id -k 2ef2fe6a00000005/44128282', 'label -k ' + OLD, 'label -k ' + OLD6])
    check('in hardware first, each connection by both its ends, then handed back',
          [h[0] for h in hw], ['drop', 'release'])
    check('the drop named the three connections\' ends, a translated one\'s with them', hw[0][1], [
        ['192.0.2.150 50100', '198.51.100.1 61000', '198.51.100.7 443'],
        ['192.0.2.151 50300', '198.51.100.9 80'],
        ['2001:db8:1::150 50400', '2001:db8:5::10 443']])
    check('handed back: the cut one, not the one the current rules made', hw[1][1], ['192.0.2.150'])
    check('the answer: what was dropped and handed back', (answer['dropped'], answer['released']), (3, 1))
    with open(os.path.join(tmp, 'state', 'state.json')) as f:
        kept = json.load(f)
    check('what the rules are now kept for the next cut', (kept['applied'], kept['cut']), ({'0': CURRENT}, 3))

    setup(tmp)
    plan(tmp, applied={'0': CURRENT}, before={'0': [OLD]})
    code, answer, calls, hw = run(tmp)
    check('the zone\'s rules as at the last cut: only the plugin\'s own connections whose label has gone',
          (answer['cut'], answer['zone_wide'], kills(calls)), (2, 0, ['label -k ' + OLD, 'label -k ' + OLD6]))
    check('no zone changed: its table not read, nor the firewall\'s addresses',
          [c for c in calls if '-T show' in c], [])

    setup(tmp)
    plan(tmp, applied=None)
    code, answer, calls, hw = run(tmp)
    check('no last cut known (a first Apply, or a reboot): every zone taken as changed', (answer['cut'], answer['zone_wide']), (3, 1))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    with open(os.path.join(tmp, 'settle'), 'w') as f:
        f.write('2')
    code, answer, calls, hw = run(tmp)
    check('pf holding the old rules for two looks: waited for, then cut', (answer['waited'], answer['settled'], answer['cut']),
          (2, True, 3))
    plan(tmp, applied={'0': [OLD]})
    with open(os.path.join(tmp, 'settle'), 'w') as f:
        f.write('99')
    code, answer, calls, hw = run(tmp)
    check('pf never holding them: cut all the same after 15 looks, and said', (answer['waited'], answer['settled'], answer['cut'],
          any('did not hold' in n for n in answer['notes'])), (15, False, 3, True))

    setup(tmp, hwdrop=False)
    plan(tmp, applied={'0': [OLD]})
    code, answer, calls, hw = run(tmp)
    check('without os-xgs-npu: the pf cut alone', (answer['cut'], answer['dropped'], answer['released'], hw), (3, None, None, []))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    code, answer, calls, hw = run(tmp, env={'HW_SLOW': '2', 'HOTSPOTPOLICY_HW_DEADLINE': '0.3'})
    check('a hardware step past its deadline: left there, the pf cut done all the same, said',
          (answer['dropped'], answer['cut'], len(kills(calls)), any('took more than 0.3 s' in n for n in answer['notes'])),
          ('unknown', 3, 3, True))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    open(os.path.join(tmp, 'noif'), 'w').close()
    code, answer, calls, hw = run(tmp)
    os.remove(os.path.join(tmp, 'noif'))
    check('the firewall\'s addresses not read: only the plugin\'s own connections cut, and said',
          (answer['cut'], answer['zone_wide'], any('own addresses' in n for n in answer['notes'])), (2, 0, True))

    setup(tmp)
    plan(tmp, expected={}, before={'0': CURRENT}, applied={'0': CURRENT})
    with open(os.path.join(tmp, 'rules-new'), 'w') as f:
        f.write('')
    code, answer, calls, hw = run(tmp)
    check('the plugin off (no rule expected): every connection of its passes cut, no zone-wide cut',
          (answer['cut'], answer['zone_wide'], kills(calls)),
          (3, 0, sorted('label -k ' + l for l in [OLD, OLD6] + CURRENT)))

    setup(tmp)
    plan(tmp, expected={'0': []}, before={'0': CURRENT}, applied={'0': CURRENT})
    with open(os.path.join(tmp, 'rules-new'), 'w') as f:
        f.write('')
    code, answer, calls, hw = run(tmp)
    check('a zone whose destinations can no longer be named (closed): every connection of its clients past the firewall cut, '
          'those to the firewall itself, a broadcast and a multicast kept', (answer['cut'], answer['zone_wide'], answer['zones']),
          (4, 1, ['0']))

    setup(tmp)
    plan(tmp, applied={'0': CURRENT})
    code, answer, calls, hw = run(tmp, '--all')
    check('--all (the removal): every connection of the plugin\'s passes, nothing else, no wait, no state written',
          (answer['cut'], answer['zone_wide'], answer['waited'], [c for c in calls if c == 'pfctl -sr']),
          (3, 0, 0, ['pfctl -sr']))

    setup(tmp)
    os.remove(os.path.join(tmp, 'state', 'apply.json'))
    code, answer, calls, hw = run(tmp)
    check('no apply.json: said, nothing cut', (code, answer['status'], answer['cut'], kills(calls)), (0, 'failed', 0, []))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    open(os.path.join(tmp, 'nostates'), 'w').close()
    code, answer, calls, hw = run(tmp)
    check('pf\'s states not read: said, nothing cut', (code, answer['status'], kills(calls)), (0, 'failed', []))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    with open(os.path.join(tmp, 'state', 'apply.json'), 'w') as f:
        f.write('{"expected": ')
    code, answer, calls, hw = run(tmp)
    check('apply.json that does not read: said, nothing cut', (code, answer['status'], kills(calls)), (0, 'failed', []))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
