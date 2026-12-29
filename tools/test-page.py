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
"""The page (src/opnsense/mvc/app/views/OPNsense/HotspotPolicy/index.volt): its script run under node, with
each lang._() given its English as Volt gives it - escaped - and stand-ins for jQuery, OPNsense's UIBootgrid,
ajaxGet, ajaxCall, mapDataToFormUI, saveFormToEndpoint and BootstrapDialog; and its markup read for what the
script asks of it - os-quota's harness.

What is checked: the cards for a status that cannot be read, the plugin off, policies in force with their
clients, pipes changed by hand and the last Apply, failed or not; the fifth card where os-xgs-npu is
installed and a policy has a limit - the tag named in XGS: Settings or not, with the lab's figure; each quiet
line shown when it should be and only then - off, without os-xgs-npu, the tag named or not or none, how an upload
limit acts, changes not applied, pipes by hand, pipes no policy needs, pf's rules unread - and the tag
written into its line as text; inspection: its card - zones pf hands to Suricata, whether it runs,
waiting for Intrusion Detection in Divert mode or for the next Apply, or a zone still diverted while it is not -
and its lines: waiting, a zone still diverted and closed until Apply, Suricata not running and what that drops,
on the coprocessor only a connection's start seen unless the tag is named, the tag named; the grid's
formatters - the destinations and those left out, escaped, each limit, each inspection, each state with the
clients, what is not applied and the pipes changed by hand; taking a policy's pipes
back, asked first, then the API with the row's id, what it did said, the page read again; Apply from each tab,
with what was cut, what the cut could not do, a step that failed and an answer that did not come, those in red;
every formatter the grid's columns name defined, every element the script looks for by id on the page; and that
nothing on the page says an upload limit holds, nor any string the GUI shows that a limit or a pipe holds: they
give what the lab measured, and only the line for a firewall without os-xgs-npu says that is not measured yet.

    python3 tools/test-page.py"""
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'HotspotPolicy', 'index.volt')

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


TEXT = open(PAGE, encoding='utf-8').read()


def volt(text):
    """Each {{ lang._('...') }} as Volt hands it to the page: the English, escaped."""
    def one(m):
        raw = m.group(1).replace("\\'", "'").replace('\\\\', '\\')
        return html.escape(raw, quote=True).replace('&#x27;', '&#039;')
    return re.sub(r"\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}", one, text)


SCRIPT = volt(TEXT.split('<script>', 1)[1].split('</script>', 1)[0])
MARKUP = TEXT.split('</script>', 1)[1]

STUBS = r'''
const ready = [], grids = {}, elements = {}, calls = [], dialogs = [];
let answers = {};
function decode(h) {
    return String(h).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'")
        .replace(/&amp;/g, '&');
}
function encode(t) {
    return String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function El(tag, cls) { this.tag = tag; this.cls = cls || ''; this.kids = []; this.txt = ''; this.shown = undefined;
    this.attrs = {}; this.dataset = {}; }
El.prototype.addClass = function (c) { this.cls = (this.cls + ' ' + c).trim(); return this; };
El.prototype.removeClass = function () { return this; };
El.prototype.append = function (e) { this.kids.push(e); return this; };
El.prototype.text = function (t) { if (t === undefined) { return this.txt; } this.txt = String(t); return this; };
El.prototype.html = function (h) { if (h === undefined) { return this.tag === 'div' ? encode(this.txt) : this.txt; }
    this.txt = this.tag === 'textarea' ? decode(h) : String(h); return this; };
El.prototype.empty = function () { this.kids = []; return this; };
El.prototype.toggle = function (b) { this.shown = !!b; return this; };
El.prototype.show = function () { this.shown = true; return this; };
El.prototype.attr = function (k, v) { if (v === undefined) { return this.attrs[k]; } this.attrs[k] = v; return this; };
El.prototype.prop = function () { return this; };
El.prototype.click = function (fn) { this.onclick = fn; return this; };
El.prototype.on = function () { return this; };
El.prototype.tab = function () { return this; };
El.prototype.data = function (k) { return this.dataset[k]; };
El.prototype.UIBootgrid = function (o) { grids[this.id] = o; return this; };
El.prototype.bootgrid = function (what) { calls.push('reload ' + this.id); return this; };
El.prototype.selectpicker = function () { return this; };
function $(arg) {
    if (typeof arg === 'function') { ready.push(arg); return undefined; }
    if (arg === document) { return { ready: function (fn) { ready.push(fn); } }; }
    if (arg instanceof El) { return arg; }
    if (typeof arg === 'string' && arg[0] === '<') {
        const m = arg.match(/^<(\w+)(?:\s+class="([^"]*)")?\s*\/?>$/);
        return new El(m[1], m[2]);
    }
    if (typeof arg === 'string' && /^#[\w-]+$/.test(arg)) {
        const id = arg.slice(1);
        if (!elements[id]) { elements[id] = new El('div'); elements[id].id = id; }
        return elements[id];
    }
    return new El('other');
}
$.each = function (o, fn) { if (Array.isArray(o)) { o.forEach(function (v, i) { fn(i, v); }); } else { Object.keys(o).forEach(function (k) { fn(k, o[k]); }); } };
$.map = function (a, fn) { const out = []; $.each(a, function (k, v) { const r = fn(v, k); if (r !== null && r !== undefined) { out.push(r); } }); return out; };
const document = {}, window = { location: { hash: '' } }, history = { pushState: function () {} };
function ajaxGet(url, data, cb) { calls.push('GET ' + url); cb(answers[url]); }
function ajaxCall(url, data, cb) { calls.push('POST ' + url); cb(url in answers ? answers[url] : { status: 'ok' }); }
function saveFormToEndpoint(url, form, cb) { calls.push('SAVE ' + url + ' ' + form); cb(); }
function mapDataToFormUI(map) { calls.push('MAP ' + Object.values(map).join(' ')); return { done: function (fn) { fn(); } }; }
const BootstrapDialog = { TYPE_WARNING: 'warning', confirm: function (o) { dialogs.push(o.title); o.callback(true); } };
const QUIET = ['hp-held', 'hp-off', 'hp-alone', 'hp-kept', 'hp-untagged', 'hp-notag', 'hp-upload', 'hp-pending', 'hp-byhand', 'hp-orphans',
    'hp-pf', 'hp-ids', 'hp-diverting', 'hp-suricata', 'hp-inspect-start', 'hp-inspect-kept'];
function cards() {
    return ((elements['hp-cards'] || { kids: [] }).kids).map(function (c) {
        return [c.cls.replace('xgs-card', '').trim(), c.kids[1].txt, c.kids[2].txt, c.kids[3].txt];
    });
}
function quiet() {
    const out = {};
    /* an explanation's text is in its inner element, the one full help shows */
    QUIET.forEach(function (id) { if (elements[id] && elements[id].shown) { out[id] = (elements[id + '-help'] || elements[id]).txt; } });
    return out;
}
'''

SCENARIO = r'''
const out = {};
const STATUS = '/api/hotspotpolicy/service/status';
answers[STATUS] = undefined;
ready.forEach(function (fn) { fn(); });
out.unreadable = { cards: cards(), quiet: quiet() };
const g = grids['grid-policies'];
out.grid = { search: g.search, get: g.get, set: g.set, add: g.add, del: g.del, toggle: g.toggle,
             formatters: Object.keys(g.options.formatters).sort(), commands: Object.keys(g.commands) };

const base = { status: 'ok', enabled: true, tag: 'hotspot_limit', tag_ok: true, zones: 2, pf: true, orphans: 0,
    xgs: { installed: false, flow_tag: '', named: false },
    counts: { policies: 2, in_force: 1, clients: 12, by_hand: 0, limits: 1, uploads: 0, pending: 0 },
    last: { apply: { at: 1763640000, mode: 'apply', status: 'ok' }, cut: { at: 1763640005, cut: 3 } },
    policies: [
        { uuid: 'u1', zone: 'Guests', zoneid: 0, state: 'in_force', skipped: {}, download: '20', upload: '', clients: 12,
          applied: true, pipes: { down4: { number: 10000, state: 'ok' }, down6: { number: 10001, state: 'ok' } } },
        { uuid: 'u2', zone: 'Lobby', zoneid: 3, state: 'zone_no_rules', skipped: { '<b>x</b>': 'unknown', 'lanip': 'self' },
          download: '', upload: '', clients: null, applied: null, pipes: {} }] };
function show(status) { answers[STATUS] = status; elements['refreshAct'].onclick(); return { cards: cards(), quiet: quiet() }; }
function patch(change) { return Object.assign({}, base, change); }
out.on = show(base);
out.off = show(patch({ enabled: false, counts: Object.assign({}, base.counts, { in_force: 0, clients: 0 }) }));
out.named = show(patch({ xgs: { installed: true, flow_tag: 'hotspot_limit', named: true } }));
out.unnamed = show(patch({ xgs: { installed: true, flow_tag: '', named: false } }));
out.notag = show(patch({ tag: '', xgs: { installed: true, flow_tag: '', named: false } }));
out.nolimit = show(patch({ xgs: { installed: true, flow_tag: '', named: false }, counts: Object.assign({}, base.counts, { limits: 0 }) }));
out.upload = show(patch({ counts: Object.assign({}, base.counts, { uploads: 1 }) }));
out.pending = show(patch({ counts: Object.assign({}, base.counts, { pending: 1 }) }));
out.byhand = show(patch({ orphans: 2, pf: false, counts: Object.assign({}, base.counts, { by_hand: 2 }) }));
['off', 'late'].forEach(function (how) {
    out['held_' + how] = show(patch({ selfcheck: how, counts: Object.assign({}, base.counts, { in_force: 0, limits: 0 }),
        policies: [Object.assign({}, base.policies[0], { state: 'held' }), base.policies[1]] }));
    out['held_' + how].cell = g.options.formatters.state({}, { uuid: 'u1' });
});
out.failed = show(patch({ last: { apply: { at: 1763640000, mode: 'apply', status: 'failed' }, cut: null } }));
out.never = show(patch({ last: { apply: null, cut: null } }));
const inspecting = Object.assign({}, base.counts, { inspected: 1, inspect_waits: 0 });
out.inspect_run = show(patch({ counts: inspecting, ids: { enabled: true, mode: 'divert', ready: true, running: true } }));
out.inspect_down = show(patch({ counts: inspecting, ids: { enabled: true, mode: 'divert', ready: true, running: false } }));
out.inspect_unknown = show(patch({ counts: inspecting, ids: { enabled: true, mode: 'divert', ready: true, running: null } }));
out.inspect_wait = show(patch({ counts: Object.assign({}, base.counts, { inspected: 0, inspect_waits: 1 }),
    ids: { enabled: true, mode: 'netmap', ready: false, running: true } }));
out.inspect_hw = show(patch({ counts: Object.assign({}, inspecting, { limits: 0 }), xgs: { installed: true, flow_tag: '', named: false },
    ids: { enabled: true, mode: 'divert', ready: true, running: true } }));
out.inspect_kept = show(patch({ counts: Object.assign({}, inspecting, { limits: 0 }),
    xgs: { installed: true, flow_tag: 'hotspot_limit', named: true }, ids: { enabled: true, mode: 'divert', ready: true, running: true } }));
out.inspect_off = show(patch({ enabled: false, counts: Object.assign({}, inspecting, { in_force: 0 }),
    ids: { enabled: true, mode: 'divert', ready: true, running: false } }));
out.inspect_next = show(patch({ counts: Object.assign({}, base.counts, { inspected: 0, inspect_waits: 0, inspect_pending: 1 }),
    ids: { enabled: true, mode: 'divert', ready: true, running: true } }));
out.inspect_closed = show(patch({ counts: Object.assign({}, base.counts, { inspected: 0, inspect_waits: 0, diverting: 1 }),
    ids: { enabled: false, mode: 'divert', ready: false, running: null } }));

show(base);
const f = g.options.formatters;
const hand = patch({ policies: [Object.assign({}, base.policies[0], { applied: false, pipes: { down4: { number: 10000, state: 'by_hand' },
    down6: { number: 10001, state: 'off' } } }), base.policies[1]] });
out.cells = {
    dest: f.destinations({ id: 'destinations' }, { uuid: 'u1', destinations: '198.51.100.0/24, servers' }),
    skipped: f.destinations({ id: 'destinations' }, { uuid: 'u2', destinations: 'servers' }),
    down: f.limit({ id: 'download' }, { uuid: 'u1', download: '20', upload: '' }),
    up: f.limit({ id: 'upload' }, { uuid: 'u1', download: '20', upload: '' }),
    force: f.state({}, { uuid: 'u1' }),
    norules: f.state({}, { uuid: 'u2' }),
    missing: f.state({}, { uuid: 'zz' }),
    noinspect: f.inspect({ id: 'inspect' }, { uuid: 'u1', inspect: '0' })
};
show(patch({ policies: [Object.assign({}, base.policies[0], { inspect: 'on' }), Object.assign({}, base.policies[1], { inspect: null })] }));
out.cells.inspect_on = f.inspect({ id: 'inspect' }, { uuid: 'u1', inspect: '1' });
out.cells.inspect_asked = f.inspect({ id: 'inspect' }, { uuid: 'u2', inspect: '1' });
show(patch({ policies: [Object.assign({}, base.policies[0], { inspect: 'ids_off' }), Object.assign({}, base.policies[1],
    { inspect: 'ids_mode' })] }));
out.cells.inspect_off = f.inspect({ id: 'inspect' }, { uuid: 'u1', inspect: '1' });
out.cells.inspect_mode = f.inspect({ id: 'inspect' }, { uuid: 'u2', inspect: '1' });
show(patch({ policies: [Object.assign({}, base.policies[0], { inspect: 'pending' }), Object.assign({}, base.policies[1],
    { inspect: 'unknown' })] }));
out.cells.inspect_pending = f.inspect({ id: 'inspect' }, { uuid: 'u1', inspect: '1' });
out.cells.inspect_unread = f.inspect({ id: 'inspect' }, { uuid: 'u2', inspect: '1' });
show(patch({ policies: [Object.assign({}, base.policies[0], { inspect: 'diverting' }), base.policies[1]] }));
out.cells.inspect_closed = f.inspect({ id: 'inspect' }, { uuid: 'u1', inspect: '1' });
out.cells.inspect_closed_unasked = f.inspect({ id: 'inspect' }, { uuid: 'u1', inspect: '0' });
show(hand);
out.cells.hand = f.state({}, { uuid: 'u1' });
show(base);
/* the empty grid's line, from the grid's own load: none, a search phrase, a row added, the last deleted, a failed call */
function load(phrase, response) {
    g.options.requestHandler({ searchPhrase: phrase, current: 1 });
    g.options.responseHandler(response);
    const e = elements['hp-policies-empty'];
    return e.shown ? e.txt : false;
}
out.empty = [load('', { rows: [], total: 0 }), load('guest', { rows: [], total: 0 }), load('', { rows: [{ uuid: 'u1' }], total: 1 }),
    load('', { rows: [], total: 0 }), load('', { status: 'failed' }), load('', undefined)];
calls.length = 0;
answers['/api/hotspotpolicy/service/reclaim/u1'] = { status: 'ok', changes: ['pipe 10004: Guests, download IPv4 made again, taken back'],
    cut: { status: 'ok', cut: 2 } };
const button = new El('button');
button.dataset['row-id'] = 'u1';
g.commands.reclaim.method.call(button);
out.reclaim = { dialogs: dialogs.slice(), calls: calls.slice(), result: elements['hp-policies-result'].txt };
calls.length = 0;
answers['/api/hotspotpolicy/service/reconfigure'] = { status: 'ok', changes: [], notes: ['Lobby: nothing registered'], warnings: [],
    errors: [], cut: { status: 'ok', cut: 4 } };
elements['applyPoliciesAct'].onclick.call(elements['applyPoliciesAct']);
out.apply_policies = { calls: calls.slice(), result: elements['hp-policies-result'].txt, cls: elements['hp-policies-result'].attrs['class'] };
calls.length = 0;
answers['/api/hotspotpolicy/service/reconfigure'] = { status: 'failed', errors: ['pipe 10000 is not in dummynet'] };
elements['applyAct'].onclick.call(elements['applyAct']);
out.apply_settings = { calls: calls.slice(), result: elements['hp-result'].txt, cls: elements['hp-result'].attrs['class'] };
/* what the cut says of itself; no answer, and a call that failed, which OPNsense hands over as the request itself */
function says(answer) {
    answers['/api/hotspotpolicy/service/reconfigure'] = answer;
    elements['applyPoliciesAct'].onclick.call(elements['applyPoliciesAct']);
    return [elements['hp-policies-result'].attrs['class'], elements['hp-policies-result'].txt];
}
const step = { status: 'ok', changes: [], notes: [], warnings: [], errors: [] };
out.says = [
    says(Object.assign({}, step, { cut: { status: 'ok', cut: 0, notes: [] } })),
    says(Object.assign({}, step, { cut: { status: 'ok', cut: 3, notes: ['the release in hardware failed'] } })),
    says(Object.assign({}, step, { status: 'failed', cut: { status: 'ok', cut: 1, settled: false, notes: ['pf did not hold the rules'] } })),
    says(Object.assign({}, step, { status: 'failed', errors: ['Filter reload did not finish. Error (1)'],
        cut: { status: 'failed', errors: ['the states could not be read'], cut: 0 } })),
    says(undefined), says({ status: 500, readyState: 4 }), says({ status: 'failed' })];
console.log(JSON.stringify(out));
'''

node = shutil.which('node')
if node is None:
    print('FAIL node is not installed, so the page\'s script cannot be run')
    sys.exit(1)

with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, 'page.js')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(STUBS + SCRIPT + SCENARIO)
    done = subprocess.run([node, path], capture_output=True, text=True, encoding='utf-8')
if done.returncode != 0:
    print('FAIL the page\'s script did not run: ' + (done.stderr or done.stdout).strip()[:800])
    sys.exit(1)
out = json.loads(done.stdout.strip().splitlines()[-1])

check('a status that cannot be read: one card that says so, no quiet line', out['unreadable'],
      {'cards': [['bad', 'Hotspot Policy', 'Status could not be read.', ' ']], 'quiet': {}})
check('the grid: on the settings API, every formatter its columns need, and the take-back command', out['grid'],
      {'search': '/api/hotspotpolicy/settings/search_policies', 'get': '/api/hotspotpolicy/settings/get_policy/',
       'set': '/api/hotspotpolicy/settings/set_policy/', 'add': '/api/hotspotpolicy/settings/add_policy/',
       'del': '/api/hotspotpolicy/settings/del_policy/', 'toggle': '/api/hotspotpolicy/settings/toggle_policy/',
       'formatters': ['destinations', 'inspect', 'limit', 'state'], 'commands': ['reclaim']})
check('on, without os-xgs-npu: four cards - one policy in force of the zones, 12 clients, no pipe by hand, the last Apply',
      [c[:3] for c in out['on']['cards']],
      [['ok', 'Policies in force', '1'], ['', 'Clients now', '12'], ['', 'Pipes changed by hand', '0'],
       ['', 'Last Apply', out['on']['cards'][3][2]]])
check('on: what the cards say under their figures', [c[3] for c in out['on']['cards']],
      ['2 zones on in Captive Portal', 'logged in, in the zones with a policy', 'none', '3 connections cut'])
check('on, without os-xgs-npu: the line that says pf alone carries the traffic, alone', list(out['on']['quiet']), ['hp-alone'])
check('off: grey cards, "off", the line that says so alone', ([c[0] for c in out['off']['cards']], out['off']['cards'][0][2:],
                                                              list(out['off']['quiet'])),
      (['', '', '', ''], ['off', 'nothing in force'], ['hp-off']))
check('os-xgs-npu with the tag named: a fifth card, kept with the host, and the line naming the tag',
      (out['named']['cards'][4], list(out['named']['quiet']), 'tag hotspot_limit, which XGS: Settings names' in
       out['named']['quiet'].get('hp-kept', '')),
      (['ok', 'Limits in hardware', 'kept with the host', 'XGS: Settings names the tag hotspot_limit'], ['hp-kept'], True))
check('os-xgs-npu, the tag not named: the fifth card says the limits do not hold, with the lab\'s figure; the line asks for '
      'the tag by its name and says the plugin never changes XGS: Settings',
      (out['unnamed']['cards'][4], list(out['unnamed']['quiet']),
       'does not name the tag hotspot_limit' in out['unnamed']['quiet'].get('hp-untagged', ''),
       'never changes XGS: Settings' in out['unnamed']['quiet'].get('hp-untagged', '')),
      (['bad', 'Limits in hardware', 'not held', 'measured: 3.6 Gbit/s up and 4.0 Gbit/s down through 10 and 20 Mbit/s limits, '
        'on an XGS 3300'], ['hp-untagged'], True, True))
check('os-xgs-npu, no tag set: said', list(out['notag']['quiet']), ['hp-notag'])
check('os-xgs-npu, no policy with a limit: no fifth card, no line about the tag', (len(out['nolimit']['cards']),
                                                                                   list(out['nolimit']['quiet'])), (4, []))
check('an upload limit in force: the line that says how it acts',
      ('hp-upload' in out['upload']['quiet'], 'hp-upload' in out['on']['quiet']), (True, False))
check('changes saved and not applied: said', 'hp-pending' in out['pending']['quiet'], True)
check('the policies switched off by the self-check, or the switch not done yet: said in a line above the tabs, none in force, the '
      'policy off in the grid and nothing waiting for Apply',
      [[out['held_' + how]['quiet'].get('hp-held', '')[:60], sorted(out['held_' + how]['quiet']), out['held_' + how]['cards'][0][:3],
        out['held_' + how]['cell']] for how in ('off', 'late')],
      [[said, ['hp-alone', 'hp-held'], ['warn', 'Policies in force', '0'], '<span class="text-warning">off</span>'] for said in
       ('Zone policies: switched off by the self-check: something it ', 'Zone policies: not yet switched off, or on again, by the sel')])
check('the line lies above the tabs', 0 < TEXT.find('id="hp-held"') < TEXT.find('id="maintabs"'), True)
check('pipes changed by hand: the card amber with its count, the line; pipes no policy needs, pf\'s rules unread: said',
      (out['byhand']['cards'][2][:3], sorted(out['byhand']['quiet'])),
      (['warn', 'Pipes changed by hand', '2'], ['hp-alone', 'hp-byhand', 'hp-orphans', 'hp-pf']))
check('the last Apply failed: its card red', out['failed']['cards'][3][0], 'bad')
check('no Apply yet: said', out['never']['cards'][3][2:], ['not yet', ' '])
check('inspection, Suricata running: a card with the zones handed to it, green; no line',
      (out['inspect_run']['cards'][4], list(out['inspect_run']['quiet'])),
      (['ok', 'Zones inspected', '1', 'Suricata is running'], ['hp-alone']))
check('inspection, Suricata not running: the card red, and the line that says what is dropped',
      (out['inspect_down']['cards'][4][:4], 'hp-suricata' in out['inspect_down']['quiet']),
      (['bad', 'Zones inspected', '1', 'Suricata is not running'], True))
check('inspection, whether Suricata runs not read: a grey card that says so, no line about it',
      (out['inspect_unknown']['cards'][4], 'hp-suricata' in out['inspect_unknown']['quiet']),
      (['', 'Zones inspected', '1', 'whether Suricata runs is not known'], False))
check('inspection asked, Intrusion Detection not in Divert mode: the card amber, waiting, and the line that says where to turn it on',
      (out['inspect_wait']['cards'][4], sorted(out['inspect_wait']['quiet'])),
      (['warn', 'Zones inspected', '0', 'Intrusion Detection is not on in Divert mode'], ['hp-alone', 'hp-ids']))
START = re.search(r'<span id="hp-inspect-start"[^>]*>\{\{ lang\._\(\'((?:[^\'\\]|\\.)*)\'\) \}\}</span>', MARKUP).group(1)
check('inspection with os-xgs-npu, the tag not named: no card for limits, the line that only a connection\'s start is seen, '
      'with the lab\'s figure and that the plugin never changes XGS: Settings',
      (len(out['inspect_hw']['cards']), list(out['inspect_hw']['quiet']),
       'first 10 seconds' in START, 'never changes XGS: Settings' in START),
      (5, ['hp-inspect-start'], True, True))
check('inspection with os-xgs-npu, the tag named: the line naming the tag, and what Suricata sees then',
      (list(out['inspect_kept']['quiet']), 'tag hotspot_limit too' in out['inspect_kept']['quiet'].get('hp-inspect-kept', ''),
       out['inspect_kept']['quiet'].get('hp-inspect-kept', '').endswith('where Suricata sees them whole.')),
      (['hp-inspect-kept'], True, True))
check('the plugin off: no inspection card, no inspection line', (len(out['inspect_off']['cards']), list(out['inspect_off']['quiet'])),
      (4, ['hp-off']))
check('inspection turned on, pf not diverting before the next Apply: the card amber, none counted, saying so; no line of '
      'inspection',
      (out['inspect_next']['cards'][4], list(out['inspect_next']['quiet'])),
      (['warn', 'Zones inspected', '0', 'handed to Suricata at the next Apply'], ['hp-alone']))
DIVERTING = re.search(r'(<span id="hp-diverting"[^>]*>)\{\{ lang\._\(\'((?:[^\'\\]|\\.)*)\'\) \}\}</span>', MARKUP)
CLOSED = 'A zone\'s rules still hand its traffic to Suricata, and Intrusion Detection is not on in Divert mode now'
BS = chr(92)
check('a zone pf still diverts while Intrusion Detection is off: the card red, the red line that its clients reach nothing '
      'until Apply here, never the line that it is not inspected',
      (out['inspect_closed']['cards'][4], sorted(out['inspect_closed']['quiet']),
       DIVERTING.group(2).replace(BS + "'", "'").startswith(CLOSED),
       'reach nothing past this firewall over IPv4 until you Apply here' in DIVERTING.group(2),
       'class="text-danger"' in DIVERTING.group(1)),
      (['bad', 'Zones inspected', '0', 'Intrusion Detection is not on in Divert mode'], ['hp-alone', 'hp-diverting'], True, True,
       True))
c = out['cells']
check('inspection in the grid: none; IPv4 handed to Suricata; asked, the status not holding it; waiting, and why; at the '
      'next Apply; not known; still diverted, red, asked or not',
      [c['noinspect'], c['inspect_on'], c['inspect_asked'], c['inspect_off'], c['inspect_mode'], c['inspect_pending'],
       c['inspect_unread'], c['inspect_closed'], c['inspect_closed_unasked']],
      ['<span class="text-muted">-</span>', '<span class="text-success">IPv4 handed to Suricata</span>', 'asked',
       '<span class="text-warning">waits: Intrusion Detection is off</span>',
       '<span class="text-warning">waits: Intrusion Detection is not in Divert mode</span>',
       '<span class="text-warning">handed to Suricata at the next Apply</span>',
       '<span class="text-warning">not known: pf&#039;s rules could not be read</span>',
       '<span class="text-danger">its rules still hand it to Suricata, which is not in Divert mode: Apply</span>',
       '<span class="text-danger">its rules still hand it to Suricata, which is not in Divert mode: Apply</span>'])
check('the destinations as the API gives them; those left out named, escaped, with why',
      [c['dest'], c['skipped']],
      ['<span dir="ltr">198.51.100.0/24, servers</span>',
       '<span dir="ltr">servers</span> <span class="text-warning">left out: <span dir="ltr">&lt;b&gt;x&lt;/b&gt;</span> (not found), '
       '<span dir="ltr">lanip</span> (an address of this firewall)</span>'])
check('a limit in Mbit/s; none', [c['down'], c['up']], ['<span dir="ltr">20 Mbit/s</span>', '<span class="text-muted">-</span>'])
check('the state: in force with its clients; a zone without its rules; a row the status does not hold',
      [c['force'], c['norules'], c['missing']],
      ['<span class="text-success">in force</span> <span class="text-muted">12 clients</span>',
       '<span class="text-warning">nothing registered: its zone has Disable firewall rules set</span>',
       '<span class="text-muted">-</span>'])
check('the state: not applied yet, and the pipes changed by hand or switched off there, by number', c['hand'],
      '<span class="text-success">in force</span> <span class="text-warning">not applied yet</span> '
      '<span class="text-muted">12 clients</span> <span class="text-warning">pipes changed by hand: 10000, 10001</span>')
check('taking back: asked first, then the API with the row\'s id, what it did said with what was cut, the page read again',
      out['reclaim'], {'dialogs': ['Take back its pipes'], 'calls': ['POST /api/hotspotpolicy/service/reclaim/u1',
                                                                      'GET /api/hotspotpolicy/service/status', 'reload grid-policies'],
                       'result': 'pipe 10004: Guests, download IPv4 made again, taken back · 2 connections cut'})
check('Apply on the Policies tab: no form saved, the Apply, what it said and cut, the page read again', out['apply_policies'],
      {'calls': ['POST /api/hotspotpolicy/service/reconfigure', 'GET /api/hotspotpolicy/service/status', 'reload grid-policies'],
       'result': 'Lobby: nothing registered · 4 connections cut', 'cls': 'text-muted'})
check('Apply on Settings: the form saved first; a failure said in red', (out['apply_settings']['calls'][:2],
                                                                          out['apply_settings']['result'],
                                                                          out['apply_settings']['cls']),
      (['SAVE /api/hotspotpolicy/settings/set frm_general', 'POST /api/hotspotpolicy/service/reconfigure'],
       'pipe 10000 is not in dummynet', 'alert alert-danger'))
check('Apply: nothing to change, and what the cut noted with what it cut, in grey', out['says'][:2],
      [['text-muted', 'Nothing to change.'], ['text-muted', 'the release in hardware failed · 3 connections cut']])
check('Apply, the new rules not in pf, or the cut not done: its own words, in red', out['says'][2:4],
      [['alert alert-danger', 'pf did not hold the rules · 1 connections cut'],
       ['alert alert-danger', 'Filter reload did not finish. Error (1) · the states could not be read']])
check('Apply without an answer, by a call that failed, or failed without a word: said in red, never "nothing to change"',
      out['says'][4:], [['alert alert-danger', 'No answer could be read.']] * 3)

# the markup and the script agree
named = set(re.findall(r'data-formatter="(\w+)"', MARKUP))
check('every formatter a column names is the grid\'s or OPNsense\'s own', sorted(named - set(out['grid']['formatters'])),
      ['commands', 'rowtoggle'])
ids = (set(re.findall(r'\bid="([\w-]+)"', MARKUP)) | set(re.findall(r"'apply_btn_id': '([\w-]+)'", MARKUP)) |
       {'frm_general_progress'})
asked = set(re.findall(r"\$\('#([\w-]+)'\)", SCRIPT)) | set(re.findall(r"'(hp-[\w-]+)'", SCRIPT.split('QUIET', 1)[0]))
check('every element the script looks for by id is on the page, or base_form\'s', sorted(asked - ids), [])
# what the page says of uploads: where the limit acts, and what the lab saw of one beside a download - never that it holds
upload = re.search(r'<span id="hp-upload"[^>]*><span class="hidden" data-for="help_for_page">\{\{ lang\._\(\'((?:[^\'\\]|\\.)*)\'\) '
                   r'\}\}</span></span>', MARKUP).group(1)
check('the upload line: where the limit acts, and what a download beside it does to both',
      ('way out of this firewall' in upload, '13 of 20 Mbit/s down and 8.5 of 10 up' in upload), (True, True))
check('nothing on the page says an upload limit holds', re.findall(r'upload[^.\']*\b(?:holds|held|measured:)', TEXT, re.I), [])
# nor that any limit holds: the lab measured what each kept to, and a limit in a connection the coprocessor carries does
# nothing - every string the GUI shows, the page's, the forms' and the model's, as source.json holds them
SOURCE = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'hotspotpolicy', 'i18n', 'ui', 'source.json')
with open(SOURCE, encoding='utf-8') as handle:
    shown = json.load(handle)
check('no string the GUI shows says a limit or a pipe holds', [s for s in shown if re.search(r'\b(?:limits?|pipes?)\b', s, re.I) and
                                                               re.search(r'\b(?:hold|holds|held)\b', s, re.I)], [])
alone = re.search(r'<span id="hp-alone"[^>]*><span class="hidden" data-for="help_for_page">\{\{ lang\._\(\'((?:[^\'\\]|\\.)*)\'\) \}\}</span>', MARKUP).group(1)
check('without os-xgs-npu, and with the tag named: the lines say where the pipes act, that the first is not measured yet, and '
      'what the lab measured of the second',
      (alone.endswith('goes through its pipes; not measured with this plugin yet.'),
       out['named']['quiet']['hp-kept'].endswith('a download through a 20 Mbit/s limit kept to 19.4 Mbit/s, an upload through a '
                                                 '10 Mbit/s limit to 9.7.')), (True, True))
check('no other string the GUI shows says that something was not measured or not run yet: the lab has',
      [s for s in shown if re.search(r'\bnot (?:measured|run)\b', s, re.I)], [alone.replace(BS + "'", "'")])

# the standard of the family's pages: one line of context on the tab, explanations behind OPNsense's full help,
# about six columns shown and the rest in the column chooser, an empty grid that says why
check('the empty grid: a line that says to add a policy, not for a search phrase, gone with a row, back when the last is '
      'deleted, not for a failed call',
      out['empty'], ['No policy yet: add one for a captive portal zone with the + button, then Apply.', False, False,
                     'No policy yet: add one for a captive portal zone with the + button, then Apply.', False, False])
check("the Policies tab opens with its line and OPNsense's full help switch",
      (bool(re.search(r'<div id="policies"[^>]*>\s*<div class="hp-bar clearfix">', MARKUP)), 'id="show_all_help_policies"' in MARKUP),
      (True, True))
check('every explanation on the page is behind full help: the three of the Policies tab, the three of os-xgs-npu and the one of '
      'upload limits above the tabs, each inside the element its state shows',
      (len(re.findall(r'<div class="hidden text-muted hp-note" data-for="help_for_policies">', MARKUP)),
       bool(re.search(r'<span id="hp-alone"[^>]*><span class="hidden" data-for="help_for_page">', MARKUP)),
       bool(re.search(r'<span id="hp-kept"[^>]*><span id="hp-kept-help" class="hidden" data-for="help_for_page">', MARKUP)),
       bool(re.search(r'<span id="hp-inspect-kept"[^>]*><span id="hp-inspect-kept-help" class="hidden" '
                      r'data-for="help_for_page">', MARKUP)),
       bool(re.search(r'<span id="hp-upload" style="display: none;"><span class="hidden" data-for="help_for_page">', MARKUP)),
       re.findall(r'<div class="text-muted hp-note">', MARKUP)),
      (3, True, True, True, True, []))
columns = re.findall(r'<th data-column-id="(\w+)"([^>]*)>', MARKUP)
check('the grid shows seven columns; Inspection and Description stay in the column chooser, and the ID hidden as before',
      ([c for c, attrs in columns if 'data-visible="false"' not in attrs], [c for c, attrs in columns if 'data-visible="false"' in attrs]),
      (['enabled', 'zone', 'destinations', 'download', 'upload', 'state', 'commands'], ['uuid', 'inspect', 'description']))

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
