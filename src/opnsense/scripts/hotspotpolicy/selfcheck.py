#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""Hotspot Policy's self-check: what is its own. The common part - when it runs, the contract read on this
firewall, the firewall hook's dry run, the safe mode, the record - is selfcheck_core.py, written here by
os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "policy": the zones' policies - the rules plugins.inc.d/hotspotpolicy.inc registers (library
OPNsense\\HotspotPolicy\\Rules: marks, passes with their pipes and inspection, the block of the rest) and the
cut at Apply (cut.py). Off, the hook registers no rule and cut.py cuts nothing: the zones' clients are decided
by the captive portal's own rules and the owner's, as before the plugin; the pipes stay in the Traffic Shaper.
Only what the rules in place rest on switches them off: OPNsense's firewall class, and its Traffic Shaper, which
loads their pipes at every start of the filter from what its template wrote - a rule whose pipe is not there drops
what it passes. What an Apply alone uses - the actions that write the shaper's and IPFW's templates and reload
them, the filter's reload, and pf's states as the cut reads them - is a warning: the rules that are loaded go on
deciding.

ITS CHECKS, beside the common ones (opnsense-policy, rules-render):
  judge_rules   the dry run's rules beyond the common judgement: a rule given a pipe written with it (dnpipe),
                one given inspection written with its divert-to - a pipe dropped is a limit gone, a divert
                dropped an inspection gone
  states-read   a warning, of no part: pf's states read as the cut reads them (cut.header(), STATE_ID, ORIGIF,
                RLABEL): each state's first line, its id and the interface it was made on; and the rule labels
                pf keeps in them, by which the cut finds what a policy's pass made

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

cut = core.own('cut')

MARKER = '# Hotspot Policy: '


def judge_rules(rules, dry):
    """A pipe or a divert the rule was given, still in what OPNsense wrote."""
    out = []
    for rule in rules:
        conf = rule.get('conf') or {}
        lines = [line for line in str(rule.get('text') or '').splitlines() if line and not line.lstrip().startswith('#')]
        descr = conf.get('descr') or '?'
        if conf.get('dn') and lines and not all(str(conf['dn']) in line for line in lines):
            out.append('%s: written without its pipe (%s)' % (descr, conf['dn']))
        if conf.get('divert-to') and lines and not all('divert-to' in line for line in lines):
            out.append('%s: written without its divert-to %s' % (descr, conf['divert-to']))
    return out


@core.check('states-read', None)
def states_read():
    """A sample of pfctl -vvs state read as the cut reads it. A state with a translated end, in brackets on its first
    line, may be a redirect's own (rdr pass): its rule number is that redirect's, which OPNsense gives no label.
    os-xgs-npu's for the coprocessor's log lines is one, and on a firewall just started the only one there."""
    text = core.pf_states_text()
    if text is None:
        return 'pfctl could not be run'
    blocks = core.state_blocks(text)
    if not blocks:
        return ''
    unread = [b for b in blocks if cut.header(b[0]) is None]
    if unread:
        return '%d of %d states not understood as the cut reads them (%s)' % (len(unread), len(blocks), unread[0][0].strip()[:120])
    no_id = [b for b in blocks if not any(cut.STATE_ID.match(line) for line in b[1:])]
    if no_id:
        return '%d of %d states without an id the cut can give pfctl -k' % (len(no_id), len(blocks))
    if not any(cut.ORIGIF.match(line) for b in blocks for line in b[1:]):
        return 'no state says the interface it was made on (origif): the cut cannot tell a zone\'s client'
    ruled = [b for b in blocks if '(' not in b[0] and any(re.search(r'\brule \d+', line) for line in b[1:])]
    if ruled and not any(cut.RLABEL.search(line) for b in blocks for line in b[1:]):
        return 'no state keeps its rule\'s label (rlabel): the cut cannot find what a policy\'s pass made'
    return ''


def in_use():
    return {'policy': (core.config().findtext('OPNsense/HotspotPolicy/general/enabled') or '0').strip() == '1'}


def switch(part, now_off):
    """The filter reloaded: the hook reads the record."""
    if part == 'policy':
        core.configctl('filter', 'reload', 'skip_alias')


def residue(part):
    return part == 'policy' and core.rules_debug_has(MARKER)


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
