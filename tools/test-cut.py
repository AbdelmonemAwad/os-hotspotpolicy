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
"""scripts/hotspotpolicy/cut.py, the cut at Apply, run as configd runs it with stand-ins
for what only a firewall has: pfctl as a small program holding pf's states as this test's file holds them -
`pfctl -vvs state` prints what is left of tools/fixtures/states-26.7.txt (as OPNsense 26.7 prints it, every
address a documentation one), a kill takes states out of it as pf does: by label the states of that label
and, with -M, each one's state the other way on another interface; by id that one state, -M or not
(pf_ioctl.c) - and ifconfig as a shell script; both write down how they were called; and os-xgs-npu's
hwdrop.py as a module of this test's that writes down what it was asked.

What is checked: pf's states read as connections - their two ends, who made them, every state's id and label;
the firewall's own addresses and its interfaces' broadcast ones read from ifconfig; then the cut - a connection one of the plugin's passes made
whose label no rule has now cut, by its label with its way out; one of a zone's clients past the firewall that
the zone's rules did not make cut, by id, only when the zone's rules changed since the last cut; never a
connection to the firewall itself, to a broadcast or multicast address, nor anyone else's; a connection the
plugin's current rules made kept; after the cut no state of a cut connection left on any interface - a UDP
one's way out among them, which would otherwise bring it back past the policy - nor a way back made from the
far end's side, and pf's states read again for it, every state read before killed by id when that reading
fails. With os-xgs-npu, in hardware first and handed back after, each connection by both its ends;
a hardware step past its deadline left there and the pf cut done all the same; without hwdrop.py the pf cut
alone. The wait for pf to hold the new rules; when they do not come, the connections of the plugin's rules that are
gone cut, each changed zone's others and the record of the last cut left for the next Apply. Then
dummynet's leftovers apply.json lists, deleted after the kills, each no rule pf holds names - one a rule
still names kept, none when pf's rules cannot be read, none at the removal (apply.php does it there). The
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
os.environ['SELFCHECK_RECORD'] = ''     # nothing switched off by the self-check, wherever this runs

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
exec "$PY" "$T/pfctl.py" "$@"
'''

# pf's states as a file of this test's: printed by -vvs state, taken out by a kill as pf takes them
PFCTL_PY = r'''
import json, os, sys
T = os.environ['T']
args = sys.argv[1:]
with open(os.path.join(T, 'calls'), 'a') as f:
    f.write('pfctl ' + ' '.join(args) + '\n')


def counted(name):
    try:
        n = int(open(os.path.join(T, name)).read())
    except (OSError, ValueError):
        n = 0
    open(os.path.join(T, name), 'w').write(str(n + 1))
    return n


def blocks():
    out = []
    for line in open(os.path.join(T, 'states')).read().splitlines():
        if line and not line[0].isspace():
            out.append([line])
        elif line and out:
            out[-1].append(line)
    return out


def ident(block):
    for line in block:
        words = line.split()
        if words[:1] == ['id:']:
            return words[1]


def label(block):
    for line in block:
        if ', rlabel ' in line:
            return line.split(', rlabel ', 1)[1].split(',')[0].split()[0]


if args == ['-sr']:
    n = counted('looks')
    if os.path.exists(os.path.join(T, 'norules')):
        sys.exit(1)
    settle = int(open(os.path.join(T, 'settle')).read()) if os.path.exists(os.path.join(T, 'settle')) else 0
    sys.stdout.write(open(os.path.join(T, 'rules-old' if n < settle else 'rules-new')).read())
elif args == ['-vvs', 'state']:
    n = counted('reads')
    if os.path.exists(os.path.join(T, 'nostates')) or (n > 0 and os.path.exists(os.path.join(T, 'nostates-again'))):
        sys.exit(1)
    sys.stdout.write(open(os.path.join(T, 'states')).read())
elif args == ['-t', '__captiveportal_zone_0', '-T', 'show']:
    sys.stdout.write('   192.0.2.150\n   192.0.2.151\n   2001:db8:1::150\n')
else:
    match = '-M' in args
    rest = [a for a in args if a != '-M']
    if len(rest) != 4 or rest[0] != '-k' or rest[2] != '-k' or rest[1] not in ('label', 'id'):
        sys.exit(1)
    held = blocks()
    if rest[1] == 'label':
        gone = {ident(b) for b in held if label(b) == rest[3]}
        if match:
            path = os.path.join(T, 'opposite.json')
            other = json.load(open(path)) if os.path.exists(path) else {}
            gone |= {o for g in list(gone) for o in other.get(g, [])}
    else:
        gone = {ident(b) for b in held if ident(b) == rest[3].split('/')[0]}
    gone &= {ident(b) for b in held}
    open(os.path.join(T, 'states'), 'w').write(''.join('\n'.join(b) + '\n' for b in held if ident(b) not in gone))
    sys.stderr.write('killed %d states\n' % len(gone))
'''

# each state's state the other way on another interface, as pf finds it by the reversed key
OPPOSITE = {'2ef2fe6a00000001': ['2ef2fe6a00000002'], '2ef2fe6a00000002': ['2ef2fe6a00000001'],
            '2ef2fe6a0000000b': ['2ef2fe6a0000000c'], '2ef2fe6a0000000c': ['2ef2fe6a0000000b']}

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
             {'src': '198.51.100.200', 'sport': 443, 'dst': '192.0.2.151', 'dport': 50200, 'protocol': 'tcp'},
             {'src': '198.51.100.50', 'sport': 443, 'dst': '192.0.2.150', 'dport': 51000, 'protocol': 'udp'}]
    back = [f['dst'] for f in flows if match(f)]
    _log('release', back)
    return len(back)
'''


def setup(tmp, hwdrop=True, states=None):
    for name in ('calls', 'hw', 'looks', 'reads', 'settle', 'nostates', 'nostates-again', 'norules'):
        try:
            os.remove(os.path.join(tmp, name))
        except OSError:
            pass
    with open(os.path.join(tmp, 'pfctl'), 'w', newline='\n') as f:
        f.write(PFCTL)
    os.chmod(os.path.join(tmp, 'pfctl'), 0o755)
    with open(os.path.join(tmp, 'pfctl.py'), 'w', newline='\n') as f:
        f.write(PFCTL_PY)
    with open(os.path.join(tmp, 'opposite.json'), 'w') as f:
        json.dump(OPPOSITE, f)
    with open(os.path.join(tmp, 'dnctl'), 'w', newline='\n') as f:
        f.write('#!/bin/sh\necho "dnctl $*" >> "$T/calls"\n')
    os.chmod(os.path.join(tmp, 'dnctl'), 0o755)
    with open(os.path.join(tmp, 'ifconfig'), 'w', newline='\n') as f:
        f.write('#!/bin/sh\n[ -f "$T/noif" ] && exit 1\ncat "%s"\n' % IFCONFIG)
    os.chmod(os.path.join(tmp, 'ifconfig'), 0o755)
    if states is None:
        shutil.copyfile(STATES, os.path.join(tmp, 'states'))
    else:
        with open(os.path.join(tmp, 'states'), 'w') as f:
            f.write(states)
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


def plan(tmp, expected=None, before=None, applied=None, tidy=None, devices=None):
    with open(os.path.join(tmp, 'state', 'apply.json'), 'w') as f:
        record = {'at': 1763640000, 'expected': {'0': CURRENT} if expected is None else expected,
                  'before': {'0': [OLD, CURRENT[0]]} if before is None else before, 'tidy': tidy or []}
        if devices is not None:
            record['devices'] = devices
        json.dump(record, f)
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
                   HOTSPOTPOLICY_HWDROP=os.path.join(tmp, 'hwdrop.py'), HOTSPOTPOLICY_DNCTL=os.path.join(tmp, 'dnctl'),
                   HOTSPOTPOLICY_SLEEP='0',
                   PYTHONDONTWRITEBYTECODE='1', PY=sys.executable)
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
    return sorted(c[len('pfctl '):] for c in calls if c.startswith('pfctl -k ') or c.startswith('pfctl -M -k '))


def left(tmp):
    """The ids of the states pf holds after the cut, in the order the file has them."""
    with open(os.path.join(tmp, 'states')) as f:
        return [l.split()[1][-2:] for l in f if l.split()[:1] == ['id:']]


KEPT = ['03', '04', '06', '08', '09', '0a']     # the fixture's states no cut takes: none of the zone's to cut

# a zone's client's UDP connection past the firewall that the owner's rules made - its two states - and a
# connection whose way back on the zone's interface was made from the far end's side by OPNsense's outbound
# pass, as a cut that left its way out let one come back: both its states by id
FAR = '''all udp 198.51.100.60:3478 <- 192.0.2.151:52000       MULTIPLE:MULTIPLE
   age 00:01:00, expires in 00:01:00, 90:80 pkts, 9000:8000 bytes, rule 130, rlabel 16070f87-a9eb-46b8-a445-13067df59479
   id: 2ef2fe6a00000020 creatorid: 44128282
   origif: igb2
all udp 198.51.100.1:62001 (192.0.2.151:52000) -> 198.51.100.60:3478       MULTIPLE:MULTIPLE
   age 00:01:00, expires in 00:01:00, 90:80 pkts, 9000:8000 bytes, rule 108, rlabel 27a06fcfb381bfe16761574956bd6c9f, allow-opts
   id: 2ef2fe6a00000021 creatorid: 44128282 gateway: 198.51.100.254@igb0
   origif: igb0
all udp 198.51.100.50:443 -> 192.0.2.150:51000       MULTIPLE:MULTIPLE
   age 00:00:20, expires in 00:01:00, 900:4000 pkts, 90000:5000000 bytes, rule 5, rlabel 02f4bab031b57d1e30553ce08e0ec131
   id: 2ef2fe6a00000022 creatorid: 44128282
   origif: igb2
all udp 198.51.100.1:62000 (192.0.2.150:51000) -> 198.51.100.50:443       MULTIPLE:MULTIPLE
   age 00:01:00, expires in 00:01:00, 9000:40000 pkts, 900000:50000000 bytes, rule 108, rlabel 27a06fcfb381bfe16761574956bd6c9f, allow-opts
   id: 2ef2fe6a00000023 creatorid: 44128282 gateway: 198.51.100.254@igb0
   origif: igb0
'''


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
check('every connection of the fixture read', len(conns), 10)
quic = conns['udp 192.0.2.150:51000 198.51.100.50:443']
check('a UDP connection (QUIC): one, from its state on the zone\'s interface and its way out',
      (quic['ids'], sorted(quic['labels'])), (['2ef2fe6a0000000b/44128282', '2ef2fe6a0000000c/44128282'],
                                               ['27a06fcfb381bfe16761574956bd6c9f', OLD]))
back = cut.states(FAR)
check('a way back made from the far end\'s side: told as the same connection as its way out, by its pair',
      back['udp 198.51.100.50:443 192.0.2.150:51000'].get('pair', 'none'), back['udp 192.0.2.150:51000 198.51.100.50:443'].get('pair'))
with open(IFCONFIG) as f:
    own = cut.own_from(f.read())
check('the firewall\'s own addresses from ifconfig, its interfaces\' broadcast ones among them, a scope cut off',
      sorted(own), sorted(['198.51.100.1', '198.51.100.255', 'fe80::1', '192.0.2.1', '192.0.2.127', '2001:db8::1',
                           '192.0.2.129', '192.0.2.255', '2001:db8:1::1', '127.0.0.1', '::1']))
check('past this firewall: an address beyond it yes; its own, a broadcast - the limited one and a subnet\'s - a multicast, '
      'a link-local one no', [cut.past_this_firewall(a, own) for a in (
          '198.51.100.7', '2001:db8:5::10', '192.0.2.129', '255.255.255.255', '192.0.2.255', '192.0.2.127', '224.0.0.251',
          'ff02::fb', 'fe80::9', '2001:db8:1::1', 'nonsense')],
      [True, True, False, False, False, False, False, False, False, False, False])

# --- the cut ------------------------------------------------------------------------------------------------

tmp = tempfile.mkdtemp(prefix='hsp-cut-')
try:
    setup(tmp)
    plan(tmp, applied={'0': [OLD, OLD6]})
    code, answer, calls, hw = run(tmp)
    check('the zone\'s rules changed: one JSON answer, exit 0, ok', (code, answer.get('status')), (0, 'ok'))
    check('cut: the three connections whose pass has gone - a TCP, a UDP and an IPv6 one - and the zone client\'s one '
          'its rules did not make', (answer['cut'], answer['zone_wide'], answer['zones']), (4, 1, ['0']))
    check('the plugin\'s own by label with their way out (-M) - what the states name and what pf held before - then '
          'pf\'s states read again and what is left by id', (kills(calls), calls.count('pfctl -vvs state')),
          (['-M -k label -k ' + OLD, '-M -k label -k ' + OLD6, '-k id -k 2ef2fe6a00000005/44128282'], 2))
    check('after the cut no state of a cut connection is left on any interface - the UDP one\'s way out, which would '
          'bring it back past the policy, among them; every other state there', left(tmp), KEPT)
    check('what pf said it killed: six states', answer['states'], 6)
    check('in hardware first, each connection by both its ends, then handed back',
          [h[0] for h in hw], ['drop', 'release'])
    check('the drop named the four connections\' ends, a translated one\'s with them', hw[0][1], [
        ['192.0.2.150 50100', '198.51.100.1 61000', '198.51.100.7 443'],
        ['192.0.2.150 51000', '198.51.100.1 62000', '198.51.100.50 443'],
        ['192.0.2.151 50300', '198.51.100.9 80'],
        ['2001:db8:1::150 50400', '2001:db8:5::10 443']])
    check('handed back: the cut ones, not the one the current rules made', hw[1][1], ['192.0.2.150', '192.0.2.150'])
    check('the answer: what was dropped and handed back', (answer['dropped'], answer['released']), (4, 2))
    with open(os.path.join(tmp, 'state', 'state.json')) as f:
        kept = json.load(f)
    check('what the rules are now kept for the next cut', (kept['applied'], kept['cut']), ({'0': CURRENT}, 4))

    setup(tmp)
    plan(tmp, applied={'0': CURRENT}, before={'0': [OLD]})
    code, answer, calls, hw = run(tmp)
    check('the zone\'s rules as at the last cut: only the plugin\'s own connections whose label has gone, by label, '
          'nothing of theirs left to kill by id', (answer['cut'], answer['zone_wide'], kills(calls), left(tmp)),
          (3, 0, ['-M -k label -k ' + OLD, '-M -k label -k ' + OLD6], ['03', '04', '05', '06', '08', '09', '0a']))
    check('no zone changed: its table not read, nor the firewall\'s addresses',
          [c for c in calls if '-T show' in c], [])

    setup(tmp)
    plan(tmp, applied=None)
    code, answer, calls, hw = run(tmp)
    check('no last cut known (a first Apply, or a reboot): every zone taken as changed', (answer['cut'], answer['zone_wide']), (4, 1))

    setup(tmp)
    plan(tmp, applied={'0': [OLD, OLD6]}, devices={'0': ['igb2']})
    code, answer, calls, hw = run(tmp)
    check('the zone\'s devices known: its client\'s connection made on the zone\'s interface cut as before',
          (answer['cut'], answer['zone_wide'], left(tmp)), (4, 1, KEPT))
    setup(tmp)
    plan(tmp, applied={'0': [OLD, OLD6]}, devices={'0': ['igb3']})
    code, answer, calls, hw = run(tmp)
    check('an address of the zone\'s table whose connection was made on another interface: not the zone\'s client '
          'there, kept', (answer['cut'], answer['zone_wide'], '05' in left(tmp)), (3, 0, True))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    open(os.path.join(tmp, 'nostates-again'), 'w').close()
    code, answer, calls, hw = run(tmp)
    check('pf\'s states not read again after the kills by label: said, every state read before killed by id - the cut '
          'done all the same', (answer['cut'], any('could not be read again' in n for n in answer['notes']),
                                [k for k in kills(calls) if k.startswith('-k id')], left(tmp)),
          (4, True, ['-k id -k 2ef2fe6a0000000%s/44128282' % i for i in '1257bc'], KEPT))

    setup(tmp, states=FAR)
    plan(tmp, before={'0': []}, applied=None)
    code, answer, calls, hw = run(tmp)
    check('a zone client\'s UDP connection the owner\'s rules made: both its states by id; a way back made from the far '
          'end\'s side by OPNsense\'s outbound pass: killed with its way out', (answer['cut'], answer['zone_wide'],
                                                                                kills(calls), left(tmp)),
          (2, 2, ['-k id -k 2ef2fe6a0000002%s/44128282' % i for i in '0123'], []))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    with open(os.path.join(tmp, 'settle'), 'w') as f:
        f.write('2')
    code, answer, calls, hw = run(tmp)
    check('pf holding the old rules for two looks: waited for, then cut', (answer['waited'], answer['settled'], answer['cut']),
          (2, True, 4))
    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    with open(os.path.join(tmp, 'settle'), 'w') as f:
        f.write('99')
    code, answer, calls, hw = run(tmp)
    with open(os.path.join(tmp, 'state', 'state.json')) as f:
        kept = json.load(f)
    check('pf never holding them (a filter reload that failed): after 15 looks the connections of the plugin\'s rules that are '
          'gone cut, the zone\'s others and the record of the last cut left for the next Apply, and said',
          (answer['waited'], answer['settled'], answer['cut'], answer['zone_wide'], kept,
           any('did not hold' in n for n in answer['notes'])), (15, False, 3, 0, {'applied': {'0': [OLD]}}, True))

    setup(tmp, hwdrop=False)
    plan(tmp, applied={'0': [OLD]})
    code, answer, calls, hw = run(tmp)
    check('without os-xgs-npu: the pf cut alone', (answer['cut'], answer['dropped'], answer['released'], hw, left(tmp)),
          (4, None, None, [], KEPT))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    code, answer, calls, hw = run(tmp, env={'HW_SLOW': '2', 'HOTSPOTPOLICY_HW_DEADLINE': '0.3'})
    check('a hardware step past its deadline: left there, the pf cut done all the same, said',
          (answer['dropped'], answer['cut'], len(kills(calls)), any('took more than 0.3 s' in n for n in answer['notes'])),
          ('unknown', 4, 3, True))

    setup(tmp)
    plan(tmp, applied={'0': [OLD]})
    open(os.path.join(tmp, 'noif'), 'w').close()
    code, answer, calls, hw = run(tmp)
    os.remove(os.path.join(tmp, 'noif'))
    check('the firewall\'s addresses not read: only the plugin\'s own connections cut, and said',
          (answer['cut'], answer['zone_wide'], any('own addresses' in n for n in answer['notes'])), (3, 0, True))

    setup(tmp)
    plan(tmp, expected={}, before={'0': CURRENT}, applied={'0': CURRENT})
    with open(os.path.join(tmp, 'rules-new'), 'w') as f:
        f.write('')
    code, answer, calls, hw = run(tmp)
    check('the plugin off (no rule expected): every connection of its passes cut, by label with its way out, no zone-wide '
          'cut', (answer['cut'], answer['zone_wide'], kills(calls), left(tmp)),
          (4, 0, sorted('-M -k label -k ' + l for l in [OLD, OLD6] + CURRENT), ['04', '05', '06', '08', '09', '0a']))

    setup(tmp)
    plan(tmp, expected={'0': []}, before={'0': CURRENT}, applied={'0': CURRENT})
    with open(os.path.join(tmp, 'rules-new'), 'w') as f:
        f.write('')
    code, answer, calls, hw = run(tmp)
    check('a zone whose destinations can no longer be named (closed): every connection of its clients past the firewall cut, '
          'those to the firewall itself, a broadcast and a multicast kept', (answer['cut'], answer['zone_wide'], answer['zones'],
                                                                              left(tmp)),
          (5, 1, ['0'], ['04', '06', '08', '09', '0a']))

    setup(tmp)
    plan(tmp, applied={'0': CURRENT})
    code, answer, calls, hw = run(tmp, '--all')
    check('--all (the removal): every connection of the plugin\'s passes with its way out, nothing else, no wait, no state '
          'written', (answer['cut'], answer['zone_wide'], answer['waited'], [c for c in calls if c == 'pfctl -sr'], left(tmp)),
          (4, 0, 0, ['pfctl -sr'], ['04', '05', '06', '08', '09', '0a']))

    # dummynet's leftovers: after the cut, each no rule pf holds names
    setup(tmp)
    plan(tmp, applied={'0': CURRENT}, before={'0': [OLD]}, tidy=[10003, 10004, 10005])
    with open(os.path.join(tmp, 'rules-new'), 'a') as f:
        f.write('pass in quick on igb2 inet6 from <__captiveportal_zone_0> to ! (self) flags S/SA keep state label "%s" '
                'dnpipe(10003, 10001) tag hotspot_limit tagged hsp_0_7e6cae97810b\n' % CURRENT[1])
    code, answer, calls, hw = run(tmp)
    dn = [c for c in calls if c.startswith('dnctl ')]
    check('dummynet\'s leftovers deleted after the cut, each no rule pf holds names; one a rule still names kept, and said',
          (answer['tidied'], dn, any('pipe 10003 stays' in n for n in answer['notes']),
           calls.index(dn[0]) > max(i for i, c in enumerate(calls) if c.startswith('pfctl -M -k') or c.startswith('pfctl -k'))),
          ([10004, 10005], ['dnctl pipe 10004 delete', 'dnctl pipe 10005 delete'], True, True))
    setup(tmp)
    plan(tmp, applied={'0': CURRENT}, before={'0': [OLD]}, tidy=[10004])
    open(os.path.join(tmp, 'norules'), 'w').close()
    code, answer, calls, hw = run(tmp)
    check('pf\'s rules not to be read: no pipe deleted, said', (answer['tidied'], [c for c in calls if c.startswith('dnctl ')],
                                                               any('stay in dummynet' in n for n in answer['notes'])), ([], [], True))
    setup(tmp)
    plan(tmp, applied={'0': CURRENT}, tidy=[10004])
    code, answer, calls, hw = run(tmp, '--all')
    check('--all (the removal): no pipe deleted here - apply.php --remove does it', [c for c in calls if c.startswith('dnctl ')], [])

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
