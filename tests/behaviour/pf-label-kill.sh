#!/bin/sh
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
# behaviour: a state keeps the label of the pass that made it - ", rlabel <label>" in pfctl -vvs state -
#            and pfctl -M -k label -k <label> kills that state and the routed connection's way out, the
#            state another rule made for it on the other interface, so no state of it is left
# relies:    src/opnsense/scripts/hotspotpolicy/cut.py, states() with its RLABEL, and cut(): the plugin's
#            connections told by their rule's label, each stale label killed with -M, the way out with it;
#            library OPNsense\HotspotPolicy\Rules: a label on every pass the plugin registers
# needs:     a kernel with VIMAGE, pf, if_epair loaded or loadable, jail, jexec, nc
# restore:   takes away the three jails and the two epair pairs the test made, and unloads if_epair when
#            the test loaded it; the appliance's own pf rules, states, interfaces and config.xml are not
#            touched at any step
#
# The connection is made, not found: three vnet jails on two epair links - a client, a router with a pf
# of its own, and a server. The router passes the client's UDP to the server's port in, on the client's
# side, by a rule with a label as the plugin's passes carry one, and lets everything out by another, as
# OPNsense's own outbound pass does: the client's datagrams make a state on each side. Then the state the
# labelled pass made must name that label, and a kill of the label with -M must take both states. UDP is
# what comes back through a way out left behind, so it is what is measured.
# Sent by os-xgs-npu's tools/behaviour/run.py, STEP set to state, test and restore.

PORT=5001
SPORT=40001
CLIENT=192.0.2.2
ROUTER_C=192.0.2.1
ROUTER_S=198.51.100.1
SERVER=198.51.100.2
# a label as the plugin's library makes one: hsp-<zone>-<twelve hex digits>
LABEL=hsp-7-0123456789ab
JC=bt_hp_c
JR=bt_hp_r
JS=bt_hp_s
W=/tmp/os-hotspotpolicy-behaviour-${BEHAVIOUR:-pf-label-kill}

# The test could not be measured: not a verdict on pf.
broken() {
	echo "could not measure: $*"
	exit 3
}

# pf did not do what the plugin relies on.
differs() {
	echo "differs: $*"
	exit 1
}

# The router's states of the client's flow, one line each: the state's first line, then its rlabel where
# the state has one - as cut.py's states() reads them, the label from ", rlabel <label>" on a later line.
flow_states() {
	jexec ${JR} pfctl -vvs state 2> /dev/null | awk -v c="${CLIENT}:${SPORT}" '
	function out() { if (cur != "") print cur " | rlabel " (lab == "" ? "-" : lab); cur = ""; lab = "" }
	/^[^ \t]/ { out(); if (index($0, c) > 0) cur = $0; next }
	cur != "" && match($0, /, rlabel [^, \t]+/) { lab = substr($0, RSTART + 9, RLENGTH - 9) }
	END { out() }'
}

case ${STEP:-} in
state)
	for j in ${JC} ${JR} ${JS}; do
		if jls -j "${j}" jid > /dev/null 2>&1; then
			echo "a jail ${j} is there already: a run before this one was not put back"
			exit 3
		fi
	done
	[ -s "${W}/epairs" ] && { echo "${W}/epairs is there already: a run before this one was not put back"; exit 3; }
	lacks=""
	[ "$(sysctl -n kern.features.vimage 2> /dev/null)" = 1 ] || lacks="${lacks} VIMAGE"
	kldstat -q -m pf || lacks="${lacks} pf"
	for c in jail jexec jls nc pfctl; do
		command -v "${c}" > /dev/null || lacks="${lacks} ${c}"
	done
	if kldstat -q -m if_epair; then
		epair=loaded
	elif [ -f /boot/kernel/if_epair.ko ]; then
		epair=loadable
	else
		lacks="${lacks} if_epair"
	fi
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	mkdir -p "${W}" && echo "${epair}" > "${W}/if_epair" || exit 3
	echo "kept: if_epair ${epair} before the test"
	;;
test)
	[ -f "${W}/if_epair" ] || broken "state kept nothing in ${W}"
	if [ "$(cat "${W}/if_epair")" = loadable ]; then
		kldload if_epair || broken "kldload if_epair"
	fi
	: > "${W}/epairs"
	for n in 1 2; do
		e=$(ifconfig epair create) || broken "ifconfig epair create"
		echo "${e%a}" >> "${W}/epairs"
	done
	set -- $(cat "${W}/epairs")
	L1=$1
	L2=$2
	for j in ${JC} ${JR} ${JS}; do
		jail -c name="${j}" host.hostname="${j}" path=/ vnet=new persist > /dev/null || broken "jail -c ${j}"
	done
	ifconfig "${L1}a" vnet ${JC} && ifconfig "${L1}b" vnet ${JR} &&
	    ifconfig "${L2}a" vnet ${JR} && ifconfig "${L2}b" vnet ${JS} || broken "giving the jails their links"
	jexec ${JC} ifconfig "${L1}a" inet ${CLIENT}/24 up &&
	    jexec ${JC} route -q add default ${ROUTER_C} > /dev/null || broken "the client's address"
	jexec ${JS} ifconfig "${L2}b" inet ${SERVER}/24 up &&
	    jexec ${JS} route -q add default ${ROUTER_S} > /dev/null || broken "the server's address"
	jexec ${JR} ifconfig "${L1}b" inet ${ROUTER_C}/24 up &&
	    jexec ${JR} ifconfig "${L2}a" inet ${ROUTER_S}/24 up &&
	    jexec ${JR} sysctl -q net.inet.ip.forwarding=1 > /dev/null || broken "the router's addresses"
	# as the plugin's pass on a zone's interface, its label on it; then a way out made by another rule, as
	# OPNsense's own "let out anything" pass; nothing else passes in
	printf 'set skip on lo0\npass in quick on %sb inet proto udp from %s to %s port %s keep state label "%s"\npass out quick inet all keep state label "let-out"\nblock in all\n' \
	    "${L1}" ${CLIENT} ${SERVER} ${PORT} ${LABEL} | jexec ${JR} pfctl -q -f - || broken "the router's pf rules"
	jexec ${JR} pfctl -q -e || broken "the router's pf"

	# three datagrams from one port of the client's: one flow, its two states in the router
	printf 'one\ntwo\nthree\n' | jexec ${JC} nc -u -w 1 -p ${SPORT} ${SERVER} ${PORT} > /dev/null 2>&1
	i=0
	until [ "$(flow_states | grep -c .)" -ge 2 ]; do
		i=$((i + 1))
		[ ${i} -le 25 ] || broken "the client's datagrams made $(flow_states | grep -c .) state(s) in the router, not one each way"
		sleep 0.2
	done
	flow_states > "${W}/before.txt"
	cat "${W}/before.txt"
	labelled=$(grep -c " | rlabel ${LABEL}\$" "${W}/before.txt")

	said=$(jexec ${JR} pfctl -M -k label -k ${LABEL} 2>&1) || broken "pfctl -M -k label -k ${LABEL}: ${said}"
	killed=$(echo "${said}" | sed -n 's/.*killed \([0-9][0-9]*\) states.*/\1/p' | head -n 1)
	left=$(flow_states | grep -c .)
	echo "pfctl -M -k label: ${said}; the flow's states left: ${left}"
	[ "${left}" = 0 ] || differs "${left} state(s) of the flow left after its label was killed with -M: the way out stays"
	[ -n "${killed}" ] || differs "pfctl -M -k label said no 'killed N states': ${said}"
	[ "${labelled}" -ge 1 ] || differs "no state of the flow names its rule's label (', rlabel ${LABEL}' in pfctl -vvs state): cut.py would not tell the plugin's connections"
	echo "the labelled pass's state names ${LABEL}, and -M -k label took it and the way out: ${killed} states, none left"
	;;
restore)
	left=""
	pairs=$(cat "${W}/epairs" 2> /dev/null)
	for p in ${pairs}; do
		for e in "${p}a" "${p}b"; do
			ifconfig "${e}" > /dev/null 2>&1 && continue
			for j in ${JC} ${JR} ${JS}; do
				ifconfig "${e}" -vnet "${j}" > /dev/null 2>&1 && break
			done
		done
	done
	for j in ${JS} ${JR} ${JC}; do
		jls -j "${j}" jid > /dev/null 2>&1 || continue
		jail -r "${j}" > /dev/null 2>&1 || left="${left} jail ${j}"
	done
	for p in ${pairs}; do
		ifconfig "${p}a" > /dev/null 2>&1 || continue
		ifconfig "${p}a" destroy || left="${left} ${p}"
	done
	if [ "$(cat "${W}/if_epair" 2> /dev/null)" = loadable ] && kldstat -q -m if_epair; then
		if ifconfig -l | tr ' ' '\n' | grep -q '^epair'; then
			left="${left} if_epair (an epair not the test's is there)"
		else
			kldunload if_epair || left="${left} if_epair"
		fi
	fi
	if [ -n "${left}" ]; then
		echo "not put back:${left}"
		exit 1
	fi
	rm -rf "${W}"
	echo "put back: no jail, no epair and no directory of the test's left"
	;;
*)
	echo "STEP must be state, test or restore"
	exit 64
	;;
esac
