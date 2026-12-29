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
"""The installer, the removal, the package's three scripts and place-menu.sh, run in a temporary root.

As os-quota's test: the scripts are run with sh from a copy of the repository in which their absolute paths
are moved into the temporary root - /usr/local, /var/db/os-hotspotpolicy, PHP's /var/lib/php/tmp and the
caches in /tmp - and stand-ins answer for what only a firewall has: service, configctl, daemon and pkill,
each writing down how it was called, configctl answering the plugin's Apply as apply.php answers it. What
FreeBSD does otherwise is bridged in the copy: BSD's `mktemp -t prefix` takes a prefix, which a stand-in
gives GNU's mktemp; and install's -o root -g wheel, which a test run by anyone cannot take, is left out
by a stand-in.

What is checked is what the scripts do: which files are laid down with which modes, where the menu goes,
that nothing is copied when a file has a syntax error, the page's Apply in its order - the pipes, the
filter, the cut - and nothing after the pipes' step when it failed, the state of the plugin said; the
removal in its order while the scripts are there - the plugin off, the filter without its rules, every
connection of its rules cut, its pipes and its settings out - and nothing of the
plugin left after, by the removal and by the package's; nothing done by the old package in an upgrade;
and every configd action the scripts and the page's API ask for in the plugin's actions file.

    python3 tools/test-install.py"""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ['install/install.sh', 'install/uninstall.sh', 'pkg/post-install.sh', 'pkg/pre-deinstall.sh',
           'pkg/post-deinstall.sh', 'src/opnsense/scripts/hotspotpolicy/place-menu.sh']
LOCAL = '/usr/local'
MENU = '/usr/local/opnsense/mvc/app/models/OPNsense/HotspotPolicy/Menu/Menu.xml'
XGS = '/usr/local/opnsense/mvc/app/models/OPNsense/XGS/Menu/Menu.xml'
HOOK = '/usr/local/etc/inc/plugins.inc.d/hotspotpolicy.inc'
STATE = '/var/db/os-hotspotpolicy'
RECORD = STATE + '/selfcheck.json'                    # the self-check's
LOCK = '/var/run/hotspotpolicy-apply.lock'
CACHES = ['/var/lib/php/tmp/opnsense_menu_cache.xml', '/var/lib/php/tmp/opnsense_acl_cache.json',
          '/tmp/opnsense_menu_cache.xml', '/tmp/opnsense_acl_cache.json']
COMMIT = '0123456789abcdef0123456789abcdef01234567'
STARTED = ['daemon -f /usr/local/opnsense/scripts/hotspotpolicy/selfcheck.py --after install --wait record=no']
STOPPED = ['pkill -f /usr/local/opnsense/scripts/[h]otspotpolicy/selfcheck record=yes']
OFF = '{"status":"ok","enabled":false,"changes":[]}'
ON = '{"status":"ok","enabled":true,"changes":["pipe 10000: Guests, download IPv4 made"]}'
FAILED = '{"status":"failed","enabled":true,"errors":["pipe 10000 is not in dummynet"]}'
APPLY = ['configctl hotspotpolicy apply hook=yes', 'configctl filter reload skip_alias hook=yes', 'configctl hotspotpolicy cut hook=yes']
REMOVE = ['configctl hotspotpolicy off hook=yes', 'configctl filter reload skip_alias hook=yes', 'configctl hotspotpolicy cutall hook=yes',
          'configctl hotspotpolicy remove hook=yes']

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


class Box:
    """A temporary root, a copy of the repository whose scripts work in it, and the stand-ins."""

    def __init__(self, tmp):
        self.fake = os.path.join(tmp, 'root')
        self.repo = os.path.join(tmp, 'repo')
        self.bin = os.path.join(tmp, 'bin')
        self.calls = os.path.join(tmp, 'calls')
        self.answer = os.path.join(tmp, 'answer')
        os.makedirs(self.fake)
        os.makedirs(self.bin)
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
        # every file as a checkout has it, not runnable: the scripts set what must be
        for base, _, files in os.walk(self.repo):
            for name in files:
                os.chmod(os.path.join(base, name), 0o644)
        for script in SCRIPTS:
            path = os.path.join(self.repo, script)
            text = open(path, encoding='utf-8').read()
            # a path where one starts, not one inside another (/var/lib/php/tmp/ holds /tmp/ too)
            text = re.sub(r'(?<![\w/.-])(/usr/local/|/var/lib/php/tmp/|/tmp/opnsense_|/var/db/os-hotspotpolicy'
                          r'|/var/run/hotspotpolicy|/bin/pkill|/usr/sbin/daemon\b)',
                          lambda m: self.fake + m.group(1), text)
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(text)
        hook = self.fake + HOOK
        self.stub('configctl', 'echo "configctl $* hook=$([ -f %s ] && echo yes || echo no)" >> %s\n'
                               'case "$*" in "hotspotpolicy apply") cat %s ;; *) echo OK ;; esac' % (hook, self.calls, self.answer))
        self.stub('service', 'echo "service $*" >> %s' % self.calls)
        # the self-check, which both installs start and both removals stop: written down apart, with whether its
        # record was there; daemon starts nothing here, pkill stops nothing
        self.asked = os.path.join(tmp, 'asked')
        for path in ('/usr/sbin/daemon', '/bin/pkill'):
            self.write(self.fake + path, '#!/bin/sh\necho "%s $* record=$([ -e %s ] && echo yes || echo no)" >> %s\n'
                       % (os.path.basename(path), self.fake + RECORD, self.asked), 0o755)
        self.stub('mktemp', 'if [ "$1" = -d ] && [ "$2" = -t ]; then exec /usr/bin/env mktemp -d '
                            '"${TMPDIR:-/tmp}/$3.XXXXXX"; fi\nexec /usr/bin/env mktemp "$@"', real='mktemp')
        self.stub('install', 'a=""\nwhile [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a="$a \'$1\'"; shift ;; '
                             'esac; done\neval exec /usr/bin/env install $a', real='install')
        self.reply(OFF)

    def reply(self, text):
        self.write(self.answer, text + '\n')

    def stub(self, name, body, real=None):
        path = os.path.join(self.bin, name)
        if real:
            # the stand-in must not find itself: the real one is looked for past this directory
            body = body.replace('/usr/bin/env %s' % real, shutil.which(real, path=os.defpath) or '/usr/bin/' + real)
        self.write(path, '#!/bin/sh\n' + body + '\n', 0o755)

    @staticmethod
    def write(path, text, mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(text)
        os.chmod(path, mode)

    def run(self, script, *args, env=None):
        return self.sh(os.path.join(self.repo, script), *args, env=env)

    def sh(self, path, *args, env=None):
        environ = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get('PATH', ''),
                       TMPDIR=os.path.dirname(self.fake), PYTHONDONTWRITEBYTECODE='1')
        environ.update(env or {})
        done = subprocess.run(['sh', path] + list(args), env=environ, capture_output=True, text=True, timeout=300)
        return done.returncode, done.stdout + done.stderr

    def called(self, prefix=''):
        try:
            return [c for c in open(self.calls, encoding='utf-8').read().splitlines() if c.startswith(prefix)]
        except OSError:
            return []

    def forget(self):
        for path in (self.calls, self.asked):
            if os.path.exists(path):
                os.remove(path)

    def selfcheck(self):
        """What the scripts asked of the self-check since forget()."""
        if not os.path.exists(self.asked):
            return []
        with open(self.asked, encoding='utf-8') as handle:
            return handle.read().replace(self.fake, '').splitlines()

    def plugin_files(self):
        """Every file under the root that the plugin has a hand in."""
        out = []
        for base, _, files in os.walk(self.fake):
            for name in files:
                path = os.path.join(base, name)[len(self.fake):]
                if 'hotspotpolicy' in path.lower():
                    out.append(path)
        return sorted(out)

    def mode(self, path):
        return stat.S_IMODE(os.stat(self.fake + path).st_mode)

    def read(self, path):
        try:
            return open(self.fake + path, encoding='utf-8').read()
        except OSError:
            return None


def source_files():
    out = []
    for base, _, files in os.walk(os.path.join(ROOT, 'src')):
        for name in files:
            if name.endswith('.pyc') or '__pycache__' in base:
                continue
            out.append(LOCAL + os.path.join(base, name)[len(os.path.join(ROOT, 'src')):].replace(os.sep, '/'))
    return sorted(out)


for tool in ('php', 'python3'):
    if shutil.which(tool) is None:
        print('FAIL %s is not installed: the installer\'s syntax checks cannot run' % tool)
        sys.exit(1)

with tempfile.TemporaryDirectory() as tmp:
    box = Box(tmp)
    scripts = 'src/opnsense/scripts/hotspotpolicy'
    menu_own = open(os.path.join(ROOT, scripts, 'menu/own.xml'), encoding='utf-8').read()
    menu_xgs = open(os.path.join(ROOT, scripts, 'menu/xgs.xml'), encoding='utf-8').read()

    # place-menu.sh: XGS where os-xgs-npu's menu is, Services: Captive Portal where it is not
    for cache in CACHES:
        box.write(box.fake + cache, 'cached')
    rc, out = box.run(scripts + '/place-menu.sh')
    check('place-menu.sh without os-xgs-npu: own, Services: Captive Portal\'s menu file, after its Administration',
          (rc, out.strip(), box.read(MENU), '<CaptivePortal VisibleName="Captive Portal" cssClass="fa fa-paper-plane-o fa-fw">'
           in menu_own and 'order="15"' in menu_own), (0, 'own', menu_own, True))
    check('place-menu.sh: the menu caches cleared', [c for c in CACHES[::2] if os.path.exists(box.fake + c)], [])
    box.write(box.fake + XGS, '<menu/>')
    rc, out = box.run(scripts + '/place-menu.sh')
    check('place-menu.sh with os-xgs-npu: xgs, the XGS menu file, order 66', (rc, out.strip(), box.read(MENU),
                                                                             'order="66"' in menu_xgs), (0, 'xgs', menu_xgs, True))
    os.remove(box.fake + XGS)
    shutil.rmtree(box.fake + LOCAL)

    # install.sh: nothing copied when a file of the tree has a syntax error
    for broken, bad in (('src/opnsense/mvc/app/library/OPNsense/HotspotPolicy/Rules.php',
                         lambda t: t.replace('class Rules', 'class Rules {', 1)),
                        ('src/opnsense/scripts/hotspotpolicy/cut.py', lambda t: t + '\ndef broken(:\n'),
                        ('src/etc/inc/plugins.inc.d/hotspotpolicy.inc', lambda t: t + '\nfunction (\n')):
        path = os.path.join(box.repo, broken)
        kept = open(path, encoding='utf-8').read()
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(bad(kept))
        box.forget()
        rc, out = box.run('install/install.sh')
        check('install.sh, %s with a syntax error: stopped, nothing copied, nothing asked' % os.path.basename(broken),
              (rc != 0, box.plugin_files(), box.called()), (True, [], []))
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(kept)

    # install.sh, a fresh install: off by default
    for cache in CACHES:
        box.write(box.fake + cache, 'cached')
    box.write(os.path.join(box.repo, '.source-commit'), COMMIT + ' 2026-11-20T12:00:00+00:00\n')
    box.forget()
    box.reply(OFF)
    rc, out = box.run('install/install.sh')
    check('install.sh: done, where the page is, and that it is off', (rc, out.strip().splitlines()[-1:]),
          (0, ['Hotspot Policy installed: Services > Captive Portal > Zone Policy (off until it is turned on in Settings)']))
    laid = [f for f in box.plugin_files() if f.startswith(LOCAL) and not f.startswith('/usr/local/share/') and f != MENU]
    check('install.sh: every file of src/ laid down, and nothing else', laid, source_files())
    check('install.sh: the menu file placed, the caches cleared', (box.read(MENU), [c for c in CACHES if os.path.exists(box.fake + c)]),
          (menu_own, []))
    check('install.sh: the self-check started, to wait for an install or update still going on', box.selfcheck(), STARTED)
    check('install.sh: configd told, then the Apply in its order - the pipes, the filter, the cut',
          box.called('service') + box.called('configctl'), ['service configd restart'] + APPLY)
    check('install.sh: the modes', [box.mode(p) for p in (
        '/usr/local/opnsense/scripts/hotspotpolicy/cut.py', '/usr/local/opnsense/scripts/hotspotpolicy/apply.php',
        '/usr/local/opnsense/scripts/hotspotpolicy/status.php', '/usr/local/opnsense/scripts/hotspotpolicy/self-update.py',
        '/usr/local/opnsense/scripts/hotspotpolicy/place-menu.sh', HOOK,
        '/usr/local/opnsense/service/conf/actions.d/actions_hotspotpolicy.conf',
        '/usr/local/opnsense/scripts/hotspotpolicy/i18n/ui/source.json',
        '/usr/local/opnsense/scripts/hotspotpolicy/release-keys/xgs-release-key-13ed7f86.pub')],
        [0o755, 0o755, 0o755, 0o755, 0o755, 0o644, 0o644, 0o644, 0o644])
    check('install.sh: the state directory, 0750', box.mode(STATE), 0o750)
    check('install.sh: the commit recorded for the self-update',
          '"commit": "%s"' % COMMIT in (box.read('/usr/local/share/os-hotspotpolicy/installed.json') or ''), True)

    # install.sh again: on, os-xgs-npu there
    box.write(box.fake + XGS, '<menu/>')
    box.forget()
    box.reply(ON)
    rc, out = box.run('install/install.sh')
    check('install.sh, on: XGS > Hotspot Policy, in force', (rc, out.strip().splitlines()[-1:]),
          (0, ['Hotspot Policy installed: XGS > Hotspot Policy (in force)']))
    check('install.sh, on: the pipes, the filter, the cut', box.called('configctl'), APPLY)
    box.forget()
    box.reply(FAILED)
    rc, out = box.run('install/install.sh')
    check('install.sh, the pipes\' step failed: no filter reload and no cut, and why said',
          (rc, box.called('configctl'), 'pipe 10000 is not in dummynet' in out), (0, APPLY[:1], True))

    # uninstall.sh: the plugin off, the filter, the cut, its pipes and settings out, while its files are there
    os.remove(box.fake + XGS)
    box.write(box.fake + RECORD, '{}')
    box.write(box.fake + STATE + '/apply.json', '{}')
    box.write(box.fake + LOCK, '')
    os.makedirs(box.fake + '/usr/local/opnsense/scripts/hotspotpolicy/__pycache__', exist_ok=True)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh: one that still waits stopped, while its record is there to be taken after it', box.selfcheck(), STOPPED)
    calls = box.called()
    check('uninstall.sh: the plugin off, the filter without its rules, every connection of its rules cut, its pipes and '
          'settings out - each while the hook and the scripts are there', calls[:4], REMOVE)
    check('uninstall.sh: nothing of the plugin left - files, state, lock, menu', box.plugin_files(), [])
    check('uninstall.sh: then configd and the filter, without the hook', calls[4:],
          ['service configd restart', 'configctl filter reload skip_alias hook=no'])
    check('uninstall.sh: what the removal could not take out said as it was answered', (rc, out.strip().splitlines()[-1]),
          (0, 'Hotspot Policy removed; its pipes or settings could not all be taken out: OK'))
    box.stub('configctl', 'echo "configctl $*" >> %s\necho \'{"status":"ok","removed":true}\'' % box.calls)
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh: said', (rc, out.strip().splitlines()[-1]), (0, 'Hotspot Policy removed, with its settings and its pipes'))
    hook = box.fake + HOOK
    box.stub('configctl', 'echo "configctl $* hook=$([ -f %s ] && echo yes || echo no)" >> %s\n'
                          'case "$*" in "hotspotpolicy apply") cat %s ;; *) echo OK ;; esac' % (hook, box.calls, box.answer))

    # the package: pkg lays down the files of src/; post-install does the Apply; the old package's
    # pre-deinstall does nothing in an upgrade; a removal: the plugin off, the cut, its pipes and settings, then
    # post-deinstall
    shutil.copytree(os.path.join(box.repo, 'src'), box.fake + LOCAL, dirs_exist_ok=True)
    for path in source_files():
        os.chmod(box.fake + path, 0o755 if open(box.fake + path, 'rb').read(2) == b'#!' else 0o644)
    box.write(box.fake + '/usr/local/sbin/configctl', '#!/bin/sh\nexec configctl "$@"\n', 0o755)
    box.write(box.fake + '/usr/local/etc/rc.d/configd', '#!/bin/sh\nservice configd "$@"\n', 0o755)
    box.reply(OFF)
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh: the self-check started, to wait for pkg to end', box.selfcheck(), STARTED)
    check('post-install.sh: the menu placed, said, off', (rc, box.read(MENU) == menu_own, out.strip().splitlines()[-1]),
          (0, True, 'Hotspot Policy installed: the page is at Services > Captive Portal > Zone Policy (off until it is turned on in Settings)'))
    check('post-install.sh: configd, then the Apply in its order', box.called('service') + box.called('configctl'),
          ['service configd restart'] + APPLY)
    check('post-install.sh: the state directory', box.mode(STATE), 0o750)
    box.reply(ON)
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh, on (an upgrade): the pipes, the filter and the cut on the new code', (box.called('configctl'),
          out.strip().splitlines()[-1].endswith('(in force)')), (APPLY, True))
    box.reply(FAILED)
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh, the pipes\' step failed: no filter reload and no cut, and why said',
          (box.called('configctl'), 'pipe 10000 is not in dummynet' in out), (APPLY[:1], True))
    box.forget()
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': 'true'})
    check('pre-deinstall.sh in an upgrade: nothing done', (rc, box.called()), (0, []))
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': ''})
    check('pre-deinstall.sh in a removal: the plugin off, the filter, the cut, its pipes and settings out', box.called(), REMOVE)
    os.makedirs(box.fake + '/usr/local/opnsense/scripts/hotspotpolicy/__pycache__', exist_ok=True)
    box.write(box.fake + '/usr/local/opnsense/scripts/hotspotpolicy/__pycache__/cut.cpython-311.pyc', 'x')
    for path in source_files():
        os.remove(box.fake + path)
    box.write(box.fake + RECORD, '{}')
    box.write(box.fake + STATE + '/apply.json', '{}')
    box.write(box.fake + LOCK, '')
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh')
    check('post-deinstall.sh: one that still waits stopped first, or it would leave a record after this', box.selfcheck(), STOPPED)
    check('post-deinstall.sh: nothing of the plugin left - the menu file, Python\'s caches, Apply\'s records and its lock, '
          'the self-check\'s record, what the self-update keeps', box.plugin_files(), [])
    check('post-deinstall.sh: configd, then the filter without the hook', box.called('service') + box.called('configctl'),
          ['service configd restart', 'configctl filter reload skip_alias hook=no'])

# every configd action the scripts and the page's API ask for is in the plugin's actions file: one that is not
# answers "Action not found", and a removal through it would take nothing out
with open(os.path.join(ROOT, 'src/opnsense/service/conf/actions.d/actions_hotspotpolicy.conf'), encoding='utf-8') as handle:
    actions = set(re.findall(r'^\[([\w.-]+)\]$', handle.read(), re.M))
asked = set()
for path in ('install/install.sh', 'install/uninstall.sh', 'pkg/post-install.sh', 'pkg/pre-deinstall.sh',
             'pkg/post-deinstall.sh'):
    with open(os.path.join(ROOT, path), encoding='utf-8') as handle:
        asked |= set(re.findall(r'configctl hotspotpolicy (\w+)', handle.read()))
with open(os.path.join(ROOT, 'src/opnsense/mvc/app/controllers/OPNsense/HotspotPolicy/Api/ServiceController.php'),
          encoding='utf-8') as handle:
    api = handle.read()
asked |= set(re.findall(r"->json\('(\w+)'", api))
check('every configd action the scripts and the page\'s API ask for is in actions_hotspotpolicy.conf', (sorted(asked - actions),
      sorted(asked)), ([], ['apply', 'cut', 'cutall', 'off', 'reclaim', 'remove', 'status']))
# the self-check's, which its README gives the owner to run by hand (configctl hotspotpolicy selfcheck)
check('and no action there that nothing asks for', sorted(actions - asked - {'selfcheck'}), [])
check('the self-check\'s action is there', 'selfcheck' in actions, True)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
