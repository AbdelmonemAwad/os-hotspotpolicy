#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) before the files of os-hotspotpolicy are removed. The scripts that cut its connections
# and take out its pipes and settings are packaged files: by post-deinstall they are gone. So, as
# install/uninstall.sh does it: the plugin switched off in config.xml, the filter reloaded without its
# rules, every connection its rules made cut, then its pipes and its own section of config.xml taken out
# (settled point nq11b).
#
# pkg runs the old package's pre-deinstall in an upgrade too, where nothing is to go: the policies, the
# pipes and the rules stay, and the new package's post-install applies them with the new code.
# PKG_UPGRADE is set in that case and no other.
if [ -n "${PKG_UPGRADE}" ]; then
	exit 0
fi

if [ -f /usr/local/sbin/configctl ]; then
	/usr/local/sbin/configctl hotspotpolicy off > /dev/null 2>&1 || true
	/usr/local/sbin/configctl filter reload skip_alias > /dev/null 2>&1 || true
	/usr/local/sbin/configctl hotspotpolicy cutall > /dev/null 2>&1 || true
	/usr/local/sbin/configctl hotspotpolicy remove > /dev/null 2>&1 || true
fi
