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
# Run by pkg(8) after the files of os-hotspotpolicy have been removed; not during an upgrade. Its
# connections were cut and its pipes and settings taken out in pre-deinstall, while the files that do it
# were there.

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-hotspotpolicy > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and the
# model's directory with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/HotspotPolicy/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/HotspotPolicy/Menu /usr/local/opnsense/mvc/app/models/OPNsense/HotspotPolicy 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml

# Nor what Python compiles beside a script it imports, which would keep the scripts' directory; nor
# Apply's records in /var/db and its lock. The plugin's directories go once empty.
rm -rf /usr/local/opnsense/scripts/hotspotpolicy/__pycache__ /var/db/os-hotspotpolicy
rm -f /var/run/hotspotpolicy-apply.lock
for d in /usr/local/opnsense/scripts/hotspotpolicy /usr/local/opnsense/mvc/app/library/OPNsense/HotspotPolicy; do
	[ -d "${d}" ] && find "${d}" -depth -type d -empty -delete 2> /dev/null
done

# the filter without the hook
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload skip_alias > /dev/null 2>&1 || true

echo "Hotspot Policy removed, with its settings and its pipes"
