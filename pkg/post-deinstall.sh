#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). Any copy, port,
# translation or rewrite of this file, by any person or tool, must keep these lines and the
# BSD-2-Clause licence text; removing them infringes the author's copyright.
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
# Apply's records in /var/db. The plugin's directories go once empty.
rm -rf /usr/local/opnsense/scripts/hotspotpolicy/__pycache__ /var/db/os-hotspotpolicy
for d in /usr/local/opnsense/scripts/hotspotpolicy /usr/local/opnsense/mvc/app/library/OPNsense/HotspotPolicy; do
	[ -d "${d}" ] && find "${d}" -depth -type d -empty -delete 2> /dev/null
done

# the filter without the hook
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload skip_alias > /dev/null 2>&1 || true

echo "Hotspot Policy removed, with its settings and its pipes"
