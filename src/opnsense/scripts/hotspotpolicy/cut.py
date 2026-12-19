#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
"""The cut at Apply (settled point nq9): the connections a changed policy no longer allows, cut once the
filter reload has put its rules in pf - a client meets its zone's policy only.

pf decides a connection at its first packet: a rule changed after that leaves it as it was, through the
pipes it had or none, to a destination taken off the list. Every pass the plugin registers carries a
label made from its zone, destination, family, pipes and tag (library OPNsense\\HotspotPolicy\\Rules), and a
state keeps its rule's label ("rlabel" in `pfctl -vvs state`, OPNsense 26.7), so what this cuts is:

  - every connection one of the plugin's passes made whose label no rule has now - a destination taken
    off, a limit set, changed from one pipe to another or taken off, another tag, a policy or the plugin
    turned off;
  - and, for a zone whose rules changed since the last cut, every connection of its logged-in clients past
    this firewall that its rules now did not make - one opened under the owner's rules before the zone had
    a policy, or while the plugin was off - on the zone's own interfaces (apply.json's "devices", read
    against each state's "origif"): an address of the zone's table that comes in on another interface is
    not the zone's client there. Never one to the firewall itself, nor to a multicast, broadcast or
    link-local address: those are not past it.

A routed connection has a state on each interface it crosses: the one the plugin's pass made, inbound on
the zone's interface, and its way out on another, made by another rule (OPNsense's "let out anything from
firewall host itself", or a NAT rule). Both go. Were the way out left, the far end's next packet would still
match it and be forwarded, and on the zone's interface - no state there any more - OPNsense's own outbound
pass would make a new one, which the client's packets then match before any rule is read: the plugin's
marks, passes and pipes never asked again. TCP does not come back that way (a stateful pass takes a SYN
alone), but UDP - QUIC among it - ICMP and every protocol without flags do. So each stale label is killed
with pfctl's -M ("kill matching states in the opposite direction (on other interfaces)", pfctl(8)), which pf
does by the state's reversed key, translated or not (pf_ioctl.c, pf_killstates_row()); then pf's states are
read again, and every state left of a connection being cut is killed by its id - the zone-wide ones, and
any way out -M did not reach (pf kills a reversed key only when one state alone has it). pf takes an id kill
as that one state, -M or not, so each id is killed on its own. A connection made again by the rules now in
force - a client's next packet through a current pass - is left as it is.

With os-xgs-npu installed, as os-quota and os-blocklists cut: on the coprocessor first, by os-xgs-npu's own
hwdrop.py (loaded from its installed place, 5 s in a thread of its own, after which the pf cut goes on
whatever it is doing) - every connection both of whose ends are a cut state's, dropped there at once, with
XGS: Settings' "Cut in hardware" on (hwdrop asks it itself); then the pf states, as above; then the same
connections handed back to the host (hwdrop's release): a connection dropped on the coprocessor stays
dropped there while its sender goes on sending, and handed back pf decides its frames again as a new
connection's - blocked, or let in under the rules as they are now. Each driver also takes a connection out
of hardware once pf no longer holds it.

The filter reload returns before pf may hold the new rules - os-quota's lab found the old ones there still
(2026-11-20) - so this first looks for the expected labels in `pfctl -sr`, a second at a time, LOOKS times
at most. If they do not come - a filter reload that failed leaves the old rules - it cuts the connections of
the plugin's rules that are gone, and leaves each changed zone's other connections, and the record of the
last cut, for the next Apply, saying so: the old rules would make them again.

Last, dummynet's leftovers: the pipes Apply took out of the Traffic Shaper's model that dummynet still holds
(apply.json's "tidy"), deleted by number now that the old rules are gone and their connections cut - each
one no rule pf holds names; one a rule still names stays for the next Apply, which lists it again.

    cut.py          after Apply's filter reload: apply.json says what the rules will be
    cut.py --all    the plugin's removal: every connection one of its passes made

One JSON answer, exit 0, always; one line in the system log for what was cut.
"""

import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
import syslog
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safemode                                                          # noqa: E402

STATE = os.environ.get('HOTSPOTPOLICY_STATE', '/var/db/os-hotspotpolicy')
PFCTL = os.environ.get('HOTSPOTPOLICY_PFCTL', '/sbin/pfctl')
DNCTL = os.environ.get('HOTSPOTPOLICY_DNCTL', '/sbin/dnctl')
IFCONFIG = os.environ.get('HOTSPOTPOLICY_IFCONFIG', '/sbin/ifconfig')
HWDROP = os.environ.get('HOTSPOTPOLICY_HWDROP', '/usr/local/opnsense/scripts/xgs/hwdrop.py')
SLEEP = float(os.environ.get('HOTSPOTPOLICY_SLEEP', '1'))
LOOKS = 15                  # looks at pf's rules after the reload, a second apart
HW_DEADLINE = float(os.environ.get('HOTSPOTPOLICY_HW_DEADLINE', '5'))   # seconds a hardware step may take
KILL_DEADLINE = 60          # seconds of state kills by id; what is left then ends on its own
UNKNOWN = 'unknown'

PASS_LABEL = re.compile(r'^hsp-([0-9]{1,2})-[0-9a-f]{12}$')
LOADED = re.compile(r'label "(hsp-([0-9]{1,2})-[0-9a-f]{12})"')
RLABEL = re.compile(r', rlabel ([^,\s]+)')
DNPIPE = re.compile(r'\bdn(?:pipe|queue)(?:\((\d+), (\d+)\)| (\d+))')     # as pfctl -sr prints them
STATE_ID = re.compile(r'^\s+id: ([0-9a-fA-F]+) creatorid: ([0-9a-fA-F]+)')
ORIGIF = re.compile(r'^\s+origif: (\S+)')
ENDPOINT_V6 = re.compile(r'^([0-9a-fA-F:.]+)\[(\d+)\]$')
_left = []                  # hardware steps left at their deadline, while they still run


def run(args, timeout=120):
    """(exit status, output) of a command; never raises."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        return 1, str(error)
    return done.returncode, (done.stdout or '') + (done.stderr or '')


def load(path, default):
    try:
        with open(path, encoding='utf-8') as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else default
    except (OSError, ValueError):
        return default


def save(path, data):
    try:
        os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
        with open(path + '.new', 'w', encoding='utf-8') as handle:
            json.dump(data, handle)
            handle.write('\n')
        os.replace(path + '.new', path)
        return True
    except OSError:
        return False


def labels_by_zone(data):
    """{zone id: set of pass labels} out of apply.json's or state.json's {zone: [labels]}."""
    out = {}
    for zone, labels in (data or {}).items():
        if isinstance(labels, list):
            out[str(zone)] = {l for l in labels if isinstance(l, str) and PASS_LABEL.match(l)}
    return out


def named_pipes():
    """Every dummynet number a rule pf holds names, or None when its rules cannot be read."""
    status, out = run([PFCTL, '-sr'])
    if status != 0:
        return None
    return {int(n) for m in DNPIPE.findall(out) for n in m if n and n != '0'}


def tidy(numbers, say):
    """dummynet's leftovers deleted by number, each no rule pf holds names: the numbers deleted."""
    numbers = sorted({n for n in numbers if isinstance(n, int) and 0 < n < 65536})
    if not numbers:
        return []
    named = named_pipes()
    if named is None:
        say('pf\'s rules could not be read: pipes %s stay in dummynet for the next Apply' % ', '.join(map(str, numbers)))
        return []
    deleted = []
    for number in numbers:
        if number in named:
            say('pipe %d stays in dummynet for the next Apply: a rule pf holds still names it' % number)
            continue
        code, said = run([DNCTL, 'pipe', str(number), 'delete'], timeout=30)
        if code == 0:
            deleted.append(number)
        else:
            say('pipe %d stays in dummynet: %s' % (number, ' '.join(said.split())[:200]))
    return deleted


def loaded():
    """{zone id: set of the plugin's pass labels} pf holds now, or None when its rules cannot be read."""
    status, out = run([PFCTL, '-sr'])
    if status != 0:
        return None
    found = {}
    for label, zone in LOADED.findall(out):
        found.setdefault(zone, set()).add(label)
    return found


# --- pf's states ---------------------------------------------------------------------------------------------

def address(end):
    """The address of an end as pf writes it: 'a.b.c.d:port', 'a.b.c.d', 'x::y[port]' or 'x::y'."""
    end = end.strip('()')
    if '[' in end:
        return end.split('[', 1)[0].lower()
    if end.count(':') == 1:
        return end.split(':', 1)[0]
    return end.lower()


def endpoint(token):
    """(address, port) of an end, as os-xgs-npu's hwdrop compares them; None for no end."""
    token = token.strip('()')
    m = ENDPOINT_V6.match(token)
    if m:
        addr, port = m.group(1), m.group(2)
    elif token.count(':') == 1 and '.' in token:
        addr, port = token.split(':', 1)
    else:
        return None
    try:
        return str(ipaddress.ip_address(addr)), int(port)
    except ValueError:
        return None


def header(line):
    """(protocol, initiator end, responder end, every (address, port) on the line) of a state's first line,
    or None - os-quota's reading of `pfctl -vvs state` (pf_print_state.c, FreeBSD 15.1). On a "<-" line, a
    state made by a packet coming in, the bare ends are the stack's side and the second made it; on a "->"
    line the stack's side is the end in brackets where there is one, and the first made it."""
    words = line.split()
    if len(words) < 6:
        return None
    for arrow in range(3, len(words) - 2):
        if words[arrow] in ('->', '<-'):
            break
    else:
        return None
    left, right = words[2:arrow], words[arrow + 1:-1]
    if not 1 <= len(left) <= 2 or not 1 <= len(right) <= 2:
        return None
    out = words[arrow] == '->'

    def stack(side):
        if out and len(side) == 2:
            return side[1].strip('()')
        return side[0]

    a, b = stack(left), stack(right)
    initiator, responder = (a, b) if out else (b, a)
    ends = {e for e in (endpoint(w) for w in left + right) if e}
    return words[1], initiator, responder, ends


def side(token):
    """An end as a connection's pair names it: (address, port) where it has a port, else the address."""
    found = endpoint(token)
    return found if found else address(token)


def states(text):
    """{connection key: {'proto', 'initiator', 'responder', 'ends', 'ids', 'labels', 'pair', 'origifs'}}: a
    routed connection has a state on each interface it crosses, grouped by its protocol and stack-side ends,
    the same on all. 'pair' is the protocol and the two stack-side ends whichever made the state, so a state
    made from the far end's side - a way back made by an outbound pass - is still told as the same
    connection's. 'origifs' are the interfaces its states were made on (pfctl's "origif:")."""
    found = {}
    cur = None
    for line in (text or '').splitlines():
        if not line:
            continue
        if not line[0].isspace():
            head = header(line)
            cur = None
            if head is None:
                continue
            proto, ini, res, ends = head
            key = '%s %s %s' % (proto, ini, res)
            cur = found.setdefault(key, {'proto': proto, 'initiator': address(ini), 'responder': address(res),
                                         'ends': set(), 'ids': [], 'labels': set(), 'origifs': set(),
                                         'pair': (proto.lower(), frozenset((side(ini), side(res))))})
            cur['ends'] |= ends
            continue
        if cur is None:
            continue
        label = RLABEL.search(line)
        if label:
            cur['labels'].add(label.group(1))
            continue
        ident = STATE_ID.match(line)
        if ident:
            cur['ids'].append('%s/%s' % (ident.group(1).lower(), ident.group(2).lower()))
            continue
        origif = ORIGIF.match(line)
        if origif:
            cur['origifs'].add(origif.group(1))
    return found


def own_from(text):
    """The firewall's own addresses and its interfaces' broadcast ones, out of `ifconfig -a`'s text: each
    `inet` and `inet6` address (CARP's among them) and each `broadcast` beside an inet one - a subnet's
    broadcast is the zone's own segment, never past this firewall."""
    found = set()
    for words in (line.split() for line in (text or '').splitlines()):
        if len(words) < 2 or words[0] not in ('inet', 'inet6'):
            continue
        heard = [words[1].split('%', 1)[0]]
        if 'broadcast' in words[2:-1]:
            heard.append(words[words.index('broadcast', 2) + 1])
        for one in heard:
            try:
                found.add(str(ipaddress.ip_address(one)))
            except ValueError:
                continue
    return found


def own_addresses():
    """own_from() of `ifconfig -a`; None when it cannot be read."""
    status, out = run([IFCONFIG, '-a'])
    return own_from(out) if status == 0 else None


def past_this_firewall(responder, own):
    """Whether a connection's far end is past the firewall: not one of its own addresses nor its interfaces'
    broadcast ones (own_from()), nor a multicast, the limited broadcast, a link-local or an unspecified one -
    the rules' own segment (library Rules, LOCAL)."""
    try:
        ip = ipaddress.ip_address(responder)
    except ValueError:
        return False
    if str(ip) in own or ip.is_multicast or ip.is_link_local or ip.is_unspecified or ip.is_loopback:
        return False
    return not (ip.version == 4 and int(ip) == 0xffffffff)


def zone_clients(zone):
    """What the portal's table of a zone's logged-in clients holds, or None when it cannot be read."""
    status, out = run([PFCTL, '-t', '__captiveportal_zone_%s' % zone, '-T', 'show'])
    if status != 0:
        return None
    found = set()
    for line in out.splitlines():
        try:
            found.add(str(ipaddress.ip_address(line.strip())))
        except ValueError:
            continue
    return found


# --- the hardware, through os-xgs-npu (os-quota's enforce.py, os-blocklists' cut.py pattern) ---------------

def hwdrop(path, say):
    """os-xgs-npu's hwdrop module from its installed place, not copied; None when it is not there or does not
    load. The module search path is put back as it was: hwdrop puts its own folder first to import flows.py."""
    if not path or not os.path.isfile(path):
        return None
    saved = list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location('xgs_hwdrop', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception as error:
        say('os-xgs-npu\'s hwdrop.py could not be loaded, nothing done in hardware: %s' % error)
        return None
    finally:
        sys.path[:] = saved


class HardwareLate(Exception):
    """A hardware step's time is up."""


class HardwareBusy(HardwareLate):
    """A hardware step left at its deadline still runs: none is started beside it."""


class Until:
    """A collection whose `in` test is `inner`'s until `stop` is set, and raises HardwareLate after: hwdrop
    asks it for each end of each connection of the flow table, so a step left at its deadline writes no
    verdict after it and ends at its next connection."""

    def __init__(self, inner, stop):
        self.inner, self.stop = inner, stop

    def __contains__(self, item):
        if self.stop.is_set():
            raise HardwareLate()
        return item in self.inner

    def __iter__(self):
        return iter(self.inner)

    def __len__(self):
        return len(self.inner)


def within(seconds, what):
    """what(stop) in a thread of its own, waited for `seconds` and no longer: its result; HardwareLate at the
    deadline, `stop` set for it; RuntimeError with the text of what it raised. No signal and no timer."""
    _left[:] = [t for t in _left if t.is_alive()]
    if _left:
        raise HardwareBusy()
    stop = threading.Event()
    done = {}

    def step():
        try:
            done['value'] = what(stop)
        except HardwareLate:
            pass
        except Exception as error:
            done['error'] = '%s: %s' % (type(error).__name__, error)

    worker = threading.Thread(target=step, name='hotspotpolicy-hwdrop', daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        stop.set()
        _left.append(worker)
        raise HardwareLate()
    if 'error' in done:
        raise RuntimeError(done['error'])
    return done.get('value')


def hardware(hw, what, groups, say):
    """One hardware step over the cut connections' ends: 'drop' or 'release'. How many connections it did;
    UNKNOWN when left at its deadline or failed; None without the step."""
    if hw is None or not groups:
        return None
    try:
        if what == 'drop':
            return int(within(HW_DEADLINE, lambda stop: hw.drop_ends([(p, Until(e, stop)) for p, e in groups])) or 0)
        if hasattr(hw, 'release'):
            def both(stop):
                ends = [(p, Until(e, stop)) for p, e in groups]

                def match(f):
                    a = (hw.address(f.get('src', '')), f.get('sport'))
                    b = (hw.address(f.get('dst', '')), f.get('dport'))
                    proto = (f.get('protocol') or '').lower()
                    return any(a in e and b in e and (not proto or proto == p) for p, e in ends)
                return hw.release(match)
            return int(within(HW_DEADLINE, both) or 0)
        if hasattr(hw, 'release_addresses'):
            addresses = {a for _p, e in groups for a, _port in e}
            return int(within(HW_DEADLINE, lambda stop: hw.release_addresses(Until(addresses, stop))) or 0)
        return None
    except HardwareBusy:
        say('the %s in hardware: a step left at its deadline still runs, none started beside it' % what)
    except HardwareLate:
        say('the %s in hardware took more than %g s and was left there' % (what, HW_DEADLINE))
    except Exception as error:
        say('the %s in hardware failed: %s' % (what, error))
    return UNKNOWN


# --- the cut -------------------------------------------------------------------------------------------------

def kill(args):
    """One pfctl state kill: how many states it took."""
    code, said = run([PFCTL] + args, timeout=30)
    m = re.search(r'killed (\d+) states', said)
    return int(m.group(1)) if code == 0 and m else 0


def cut(everything=False, now=time.time):
    notes = []
    say = notes.append
    plan = {} if everything else load(os.path.join(STATE, 'apply.json'), None)
    if plan is None:
        return {'status': 'failed', 'errors': ['apply.json is not there: Apply did not run its first step'], 'cut': 0}
    kept = load(os.path.join(STATE, 'state.json'), {})
    expected = labels_by_zone(plan.get('expected'))
    applied = labels_by_zone(kept.get('applied')) if 'applied' in kept else None
    before = labels_by_zone(plan.get('before'))
    every = set().union(*expected.values()) if expected else set()

    # pf holds the new rules only some time after the reload returns
    looks = 0
    held = loaded()
    while not everything and looks < LOOKS and held is not None and held != {z: l for z, l in expected.items() if l}:
        time.sleep(SLEEP)
        looks += 1
        held = loaded()
    settled = everything or held == {z: l for z, l in expected.items() if l}
    if not settled:
        say('pf did not hold the rules Apply expects after %d looks: only the connections of the plugin\'s rules '
            'that are gone were cut; each changed zone\'s other connections are left for the next Apply' % looks)

    status, text = run([PFCTL, '-vvs', 'state'])
    if status != 0:
        return {'status': 'failed', 'errors': ['pf\'s states could not be read: nothing was cut'], 'cut': 0,
                'waited': looks, 'settled': settled}
    connections = states(text)

    # the plugin's own connections whose label no rule has now
    stale_labels = set()
    cutting = {}
    for key, conn in connections.items():
        ours = {l for l in conn['labels'] if PASS_LABEL.match(l)}
        if ours and not ours & every:
            stale_labels |= ours
            cutting[key] = conn
    # the fallback for states the reading did not name: labels pf held before, or at the last cut, gone now
    for labels in list(before.values()) + list((applied or {}).values()):
        stale_labels |= labels - every

    # each zone whose rules changed since the last cut: its clients' connections past the firewall that its
    # rules now did not make - not while pf may still hold the old rules (a filter reload that failed), which
    # would make them again; nor is the last cut then recorded as done, so the next Apply sees the change
    changed = [] if everything or not settled else sorted(z for z, l in expected.items()
                                                          if applied is None or applied.get(z) != l)
    own = own_addresses() if changed else set()
    if changed and own is None:
        say('the firewall\'s own addresses could not be read: only the plugin\'s own connections were cut')
        changed = []
    wide = 0
    devices = plan.get('devices') if isinstance(plan.get('devices'), dict) else {}
    for zone in changed:
        clients = zone_clients(zone)
        if clients is None:
            say('the table of zone %s could not be read: its clients\' other connections were not cut' % zone)
            continue
        # a zone's client is one on the zone's own interfaces: an address of its table seen on another
        # interface (an allowed address, a session the portal kept from elsewhere) is not its client there
        own_devices = {d for d in devices.get(zone) or [] if isinstance(d, str)}
        for key, conn in connections.items():
            if key in cutting or conn['initiator'] not in clients or conn['labels'] & expected[zone]:
                continue
            if own_devices and conn['origifs'] and not conn['origifs'] & own_devices:
                continue
            if past_this_firewall(conn['responder'], own):
                cutting[key] = conn
                wide += 1

    hw = hwdrop(HWDROP, say) if cutting else None
    groups = [(conn['proto'].lower(), conn['ends']) for conn in cutting.values() if conn['ends']]
    dropped = hardware(hw, 'drop', groups, say)

    # the plugin's own by their label, a call each, with their way out (-M): every state its passes made,
    # read here or not
    killed = 0
    for label in sorted(stale_labels):
        killed += kill(['-M', '-k', 'label', '-k', label])
    # then what is left of every connection being cut, read again, by id: the zone-wide ones, a way out -M
    # did not reach, a state made again from the far end's side; never one the rules in force made again
    rest = []
    if cutting:
        pairs = {conn['pair'] for conn in cutting.values()}
        status, text = run([PFCTL, '-vvs', 'state'])
        if status == 0:
            rest = [conn for conn in states(text).values() if conn['pair'] in pairs and not conn['labels'] & every]
        else:
            say('pf\'s states could not be read again after the kills by label: every state read before is killed by id')
            rest = list(cutting.values())
    until = now() + KILL_DEADLINE
    left = 0
    for conn in rest:
        for ident in conn['ids']:
            if now() >= until:
                left += 1
                continue
            killed += kill(['-k', 'id', '-k', ident])
    if left:
        say('%d states were not killed within %d s: their connections end on their own' % (left, KILL_DEADLINE))
    released = hardware(hw, 'release', groups, say)
    tidied = [] if everything else tidy(plan.get('tidy') if isinstance(plan.get('tidy'), list) else [], say)

    if not everything and settled:
        if not save(os.path.join(STATE, 'state.json'), {'applied': {z: sorted(l) for z, l in expected.items()},
                                                          'at': int(now()), 'cut': len(cutting)}):
            say('state.json could not be written: the next Apply cuts each zone\'s other connections again')
    result = {'status': 'ok', 'cut': len(cutting), 'zone_wide': wide, 'states': killed, 'dropped': dropped,
              'released': released, 'zones': changed, 'waited': looks, 'settled': settled, 'tidied': tidied,
              'notes': notes}
    return result


def line(result):
    text = 'Apply cut %d connection%s' % (result['cut'], '' if result['cut'] == 1 else 's')
    if result.get('zone_wide'):
        text += ' (%d of them opened before their zone\'s rules changed)' % result['zone_wide']
    if result.get('dropped') not in (None, 0):
        text += ', %s dropped in hardware first' % result['dropped']
    if result.get('released') not in (None, 0):
        text += ', %s handed back to the host' % result['released']
    if result.get('tidied'):
        text += '; pipe%s %s deleted from dummynet, no rule naming %s' % (
            '' if len(result['tidied']) == 1 else 's', ', '.join(map(str, result['tidied'])),
            'it' if len(result['tidied']) == 1 else 'them')
    return text


def main(argv):
    everything = '--all' in argv[1:]
    try:
        if safemode.off('policy'):
            # switched off by the self-check (selfcheck.py): no policy's rule is loaded, so every connection one
            # made would look stale - nothing is cut until the policies are back
            result = {'status': 'ok', 'cut': 0, 'notes': ['the cut: the policies are switched off by the self-check; nothing cut']}
        else:
            result = cut(everything)
    except Exception as error:      # a cut never fails its caller: it says what it could not do
        result = {'status': 'failed', 'errors': ['the cut stopped: %s: %s' % (type(error).__name__, error)], 'cut': 0}
    try:
        syslog.openlog('hotspotpolicy', 0, syslog.LOG_USER)
        if result.get('status') == 'ok' and (result['cut'] or result.get('notes') or result.get('tidied')):
            syslog.syslog(syslog.LOG_NOTICE, line(result))
        for message in result.get('notes', []) + result.get('errors', []):
            syslog.syslog(syslog.LOG_NOTICE, message)
    except OSError:
        pass
    print(json.dumps(result, default=sorted))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
