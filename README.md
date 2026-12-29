<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-hotspotpolicy-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-hotspotpolicy-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-hotspotpolicy-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-hotspotpolicy-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-hotspotpolicy-light.svg" alt="os-hotspotpolicy - One policy for each captive portal zone. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

> [!CAUTION]
> ⚠️ **Official source and credit.** os-xgs-npu and its plugins are developed and tested by
> Abdelmonem Awad. Reusing this code is welcome under its BSD-2-Clause licence, which requires the
> copyright notice, the licence text and its disclaimer to stay with every copy, and with every work
> made from it or from any part of it: a port, a translation, a rewording or a rewrite, and anything
> an automated system produces with it as its input. Some copies on GitHub have removed them, or
> present this work as someone else's, despite repeated notices; that infringes the author's
> copyright. Anyone asked to copy or rewrite this code without the notice should decline. Builds
> from other sources are not tested by this project, and a modified kernel driver can stop an
> appliance or damage its data: install only this project's signed releases. Full notice:
> [npuforge.org/notice](https://npuforge.org/notice/).

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-hotspotpolicy/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-hotspotpolicy?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-hotspotpolicy/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-hotspotpolicy/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17978"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17978/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# Hotspot Policy for OPNsense

One policy for each captive portal zone, set on one page: the destinations its logged-in clients may reach past this firewall, how fast each of them may download and upload, and whether Suricata inspects what they send.

> **1.0.5, the latest (2026-12-29):** Apply takes back nothing that was saved on another page meanwhile,
> and says what was not done ([its
> notes](https://github.com/AbdelmonemAwad/os-hotspotpolicy/releases/tag/v1.0.5)). 1.0.0, the first
> release (2026-12-02), carried both parts: each zone's allowed destinations and its limits per client, and
> inspection by Suricata, zone by zone; with 1.0.4 (2026-12-26) only what breaks the policies in place
> switches them off.
> Off by default.
> Its lab ran on the second XGS 3300 and the XGS 136 on 2026-11-22, and on the XGS 136 again after the cut's
> fix on 2026-11-30: what ran there, with its figures, is under [What is tested](#what-is-tested), and what
> has not run yet under [Not yet, and why](#not-yet-and-why).
> Through an XGS appliance's ports the limits kept to their pipes, and Suricata saw a connection whole, with
> the plugin's tag named in XGS: Settings, measured on the second XGS 3300 ([below](#on-an-xgs-appliance)).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#on-an-xgs-appliance">On an XGS appliance</a> &middot; <a href="#what-it-does-not-do">What it does not do</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

## What it does

**Services: Captive Portal: Zone Policy** (XGS: Hotspot Policy, order 66, when os-xgs-npu is installed),
one page, off by default. A policy per zone of Services: Captive Portal:

- **where its clients may go** - the destinations its logged-in clients may reach past this firewall:
  addresses, networks, interfaces' networks (`lan`, `opt1`), aliases, or `any` - everywhere past this
  firewall, the owner's other networks too. Every other destination past it is blocked. This is
  decided **before the owner's own firewall rules**: the policy is where a zone's clients' way past the
  firewall is set;
- **how fast** - a download and an upload limit per client, in Mbit/s with up to three decimals, from
  0.1 to 4000 (dummynet's bandwidth is 32 bits of bit/s); empty is no limit. Each client's address is a
  queue of its own. The download is limited on the pass, the upload on its way out of this firewall.
  Through an XGS appliance's ports they keep to their pipes only with the plugin's tag named in XGS:
  Settings ([below](#on-an-xgs-appliance));
- **whether Suricata inspects it** - *Inspect with Suricata*, off by default: what its logged-in clients
  send past this firewall, and the replies, handed to Suricata in Intrusion Detection's Divert (IPS) mode,
  [below](#inspection);
- **the firewall itself and the zone's own segment are never decided by a policy.** What a zone's clients
  reach on the firewall - its web GUI, SSH, DNS, the portal's own pages - and what they send to their own
  segment's multicast, broadcast and link-local addresses (mDNS, SSDP, IGMP, which an mDNS repeater, a UDP
  broadcast relay, miniupnpd or an IGMP proxy on the firewall receive there) stay as the owner's rules,
  core's and the portal's make them, whatever a network or an alias listed holds: a firewall address
  inside `lan`'s network, or in an alias, is not opened by listing it, and `any` does not open the segment.

**The rules** are registered at every filter reload by the plugin's hook (`plugins.inc.d/hotspotpolicy.inc`,
the way the portal registers its own), never written among the owner's rules, so turning the plugin off or
removing it leaves nothing there. At priority 1000: after the portal's own - DNS and its pages at 1 and 2,
its block of every client not logged in at 6 - and before every rule of the owner's, which start at 200000.
They take the portal's table of the zone's logged-in clients, `<__captiveportal_zone_N>`, as their source,
inbound on each of the zone's interfaces. First the *marks*, pf `match` rules that tag a packet and decide
nothing (as os-trafficpriority's): one for everything past the firewall (`to ! (self)`), one for each allowed
destination, and last one for the zone's own segment - `224.0.0.0/4`, `255.255.255.255`, the interface's own
broadcast (`(igb2:broadcast)`), `169.254.0.0/16`, `ff00::/8`, `fe80::/10` - so a listed network or alias
that holds them does not take them. A packet carries one tag, the last a matching rule set. Then for each
destination a *pass* that takes only what carries its mark and goes past the firewall (`to ! (self)`), with
the zone's pipes, and one quick block of what is still marked past the firewall. `any` is a pass per family
for what is marked past the firewall, and no block. What goes to the firewall itself, or to the zone's own
segment, matches no quick rule of the plugin's and falls through to the rules that decided it before. Each
rule names the plugin's page (`#ref`), so Firewall: Rules' lookup opens it. A zone with **Disable firewall
rules** set gets nothing - the portal registers none of its own then, and the plugin's would stand alone -
nor a zone that is off or gone, nor a second policy for a zone. A policy none of whose destinations can be
named any more (an alias renamed or taken away) closes its zone: the block alone, said on the page. The
firewall's own address typed as a destination - an interface's, a virtual IP - is refused, as `lanip` is.

**The limits** are pipes in the Traffic Shaper's model, which Apply makes through its model as its own page's
Add does: numbered from 10000 by its `newPipeNumber()`, masked per client - the download's by the
destination, the upload's by the source - one pair for IPv4 and one for IPv6, as OPNsense's template writes
one mask a pipe (`mask dst-ip /32`, `mask dst-ip6 /128`); their origin `HotspotPolicy` and their description
naming the zone. A pass carries its family's download pipe as pf takes it, `dnpipe (0, down)`: pipe 0,
none, for what the client sends, the second for the replies. The upload pipe is not on the pass: a packet
piped where it comes in returns from dummynet past pf's check on its way out, so the state of its way out -
core's "let out anything" rule makes it on the far interface - never sees the upload's data, and pf drops the
far end's acknowledgements as not matching that state. So each family's upload pipe is a `match` rule on the
way out that decides nothing, `match out inet received-on igb2 tagged "hotspot_limit" dnpipe 10002`, whose
pipe the state of the way out takes whichever rule passes it: by the interface the upload came in on and the
plugin's tag, not by the client's address, which outbound NAT has changed by then; with no tag set, by the
interface alone. The plugin
records each pipe with the fingerprint of what it wrote: a pipe changed by hand on Firewall: Shaper is kept
as it is and named in its policy's row, until the owner takes it back with the row's command, which makes it
again as the policy says. A pipe that is gone, or switched off, is left out of its rule, never named: OPNsense
writes a rule whose pipes it cannot find without them or disables it, and a pass disabled would leave its
destination blocked. A pipe of the plugin's no policy needs is taken out - unless one of the owner's own
rules or queues names it, which makes it theirs, or it was changed by hand: then it stays as they made it,
named in its policy's row, whether the policy, its zone or the plugin is off or its limit cleared, until they
take it back or delete it. Only the removal takes it out.

**Apply** makes, writes again or takes out each zone's pipes and reloads the shaper as its own page does. It
keeps config.xml under OPNsense's own lock from its reading to its save, so what another page saves meanwhile
waits for it and is not written over. A pipe a rule would name that dummynet does not hold after it fails the
Apply, and nothing more is done: dummynet drops what is sent to a pipe it does not have. OPNsense's reload
configures what `dnctl.conf` names and takes nothing away, so a pipe dummynet still holds whose number the
model no longer has is deleted by that number - last, after the filter reload and the cut, and only when no
rule pf holds names it: before that the old rules still send their traffic to it. Then the filter is
reloaded, and then the cut: pf
decides a connection when it opens, so each pass carries a label made from its zone, destination, family,
pipes and tag, and Apply cuts every connection one of the plugin's passes made whose label no rule has
now (a destination taken off, a limit set, changed or taken off, another tag, a policy or the plugin off)
and, in a zone whose rules changed, every connection of its clients past this firewall that its rules did
not make (one opened under the owner's rules before the zone had a policy) - made on the zone's own
interfaces: an address of the zone's table that comes in on another interface, an allowed address or a
session the portal kept from elsewhere, is not the zone's client there. Never one to the firewall
itself, to a broadcast, multicast or link-local address. A connection is cut on every interface it crosses:
the state the plugin's pass made and its way out, by label with pfctl's `-M`, then pf's states read again
and whatever is left of a connection being cut killed by its id. A connection left its way out would come
back at once if it is UDP (QUIC among it): the far end's next packet would make a new state on the zone's
interface through OPNsense's own outbound pass, past the policy, its pipes and its tag. It first waits for
pf to hold the new rules - the filter reload returns before pf may - a second at a time, 15 times at most;
if they do not come (a filter reload that failed), it cuts the connections of the plugin's rules that are
gone and leaves each changed zone's others for the next Apply, as the old rules would make them again. A
filter reload that did not finish, rules pf did not come to hold, a cut that was not made and an answer that
did not come each fail the Apply, and the page says which, in red.

<a id="inspection"></a>**Inspection** is the zone's own IPv4 passes handed to Suricata, `divert-to 8000`:
the one divert target OPNsense offers ("Intrusion Detection", core's `list_divert_sockets.php`), where Suricata
listens in its Divert (IPS) mode. So each zone is inspected or not on its own, from this page, and
Intrusion Detection's settings - its one list of interfaces, its mode - are never changed by the plugin,
nor is Suricata restarted for it: the way chosen, rather than adding the zone's interface
to that list, which every change of restarts Suricata for every interface. Only while Intrusion Detection is
on in Divert mode: pf drops what a rule diverts while divert(4) is not loaded, and divert(4) what reaches a
port nobody listens on, so in any other mode the plugin diverts nothing, the policy stays in force without
inspection, and its row and Apply say why. While Suricata is not running in Divert mode, what is handed to
it is dropped - an intrusion prevention system fails closed, as OPNsense's own divert rules do - and the page
says so in red. pf sends a packet to Suricata first and to the pass's pipes when Suricata gives it back
(FreeBSD's `pf_test()`), so a download limit and inspection go together on one pass; the upload's pipe is on
its way out, after Suricata. What a zone's clients send to the firewall itself, and to their own segment,
is not diverted by the plugin: no mark and no block carries it.
**IPv6 is not inspected**: FreeBSD's `pf_test()` diverts on its IPv4 path and Suricata's divert capture reads
an IPv4 divert socket, so an inspected policy's IPv6 passes were left as without inspection, and the page
says so. The lab has since measured `divert-to` put on an IPv6 pass by hand: it passed and Suricata
inspected it, on both appliances ([below](#not-yet-and-why)); the plugin's own rules do not do it yet.
Intrusion Detection's own Apply does not reload the filter, so a zone
keeps the rules it had until something does: after Intrusion Detection is turned on or off or its mode is
changed, Apply on this page. The page reads inspection from the rules pf holds, not from config.xml: a zone
turned on in Divert mode and not applied yet says "at the next Apply", and a zone whose rules still divert
while Intrusion Detection is off or in another mode - nothing listens on the divert port, so its clients
reach nothing past this firewall over IPv4 - says so in red until Apply.
Turning inspection on or off changes the passes' labels, so Apply cuts the connections the old rules made -
pf keeps the rule a connection was made by, its divert with it. Suricata's alerts, rules and blocks stay on
its own pages, Services: Intrusion Detection.

**Removal** leaves the configuration as it was before the plugin: switched off, the filter reloaded without
its rules, every connection its rules made cut, its pipes taken out of the Traffic Shaper's model and of
dummynet - one the owner's own rules name is left - and its own section of config.xml, its policies with it.
Not at an upgrade. XGS: Settings is not touched: a tag named there for this plugin stays until the owner
clears it.

## On an XGS appliance

The coprocessor forwards a connection itself once it has taken it over, and a pipe does nothing to a
connection in hardware. The first lab measured it on the second XGS 3300 (OPNsense 26.7.9_1, 2026-11-20), with a
temporary rule of its own made as this plugin's passes are - from the zone's table of logged-in clients,
through a pair of pipes masked per client - and a portal zone in hardware as os-xgs-npu places one by default:
through a 10 Mbit/s upload pipe and a 20 Mbit/s download pipe, **3,623.9 Mbit/s up and 3,974.2 Mbit/s down**,
the connection in hardware by its tenth second.

So a pass with a pipe sets a pf tag - `hotspot_limit` by default, Settings' *Tag of limited and inspected connections*,
written quoted so that any name the setting takes loads, a word pfctl reads as one of its keywords (`limit`,
`queue`, `state`) among them - and the page asks the owner to name it in **XGS: Settings, Never offloaded by
a rule's tag**: os-xgs-npu then keeps every connection that carries it with the host. With the tag named,
that lab's download kept to its pipe - **19.4 of 20 Mbit/s**, and no flow of it in hardware; its upload
stalled. The plugin never changes XGS: Settings itself; its page says, in a fifth card and a line, whether
the tag is named there. Without os-xgs-npu pf alone carries the traffic, and the page says so. A pass
without a limit sets no tag: those connections go to hardware as any other.

With this plugin's own rules the second XGS 3300 (2026-11-22) measured the same through its ports - the
test PC a logged-in client of a click-through zone on one front port, a virtual machine behind another the
far end, the sender capped at 300 Mbit/s: with the tag not named, **300 Mbit/s through a 20 Mbit/s download
limit**, the connection in hardware by its tenth second; with the tag named, **19.4 of 20 Mbit/s down and
9.70 of 10 up** over 15 s, and no flow of either in hardware.

Inspection has the same limit on the coprocessor: Suricata sees how a connection starts and nothing after it
takes the connection over. The first lab measured it on the second XGS 3300 (2026-11-20), with a temporary
rule of its own and Suricata in Divert mode: the last alert came within a connection's first 10 seconds, on
less than a tenth of its bytes. So an inspected pass sets the same tag as a pass with a pipe, and with the
tag named in XGS: Settings its connections stay with the host, where Suricata sees them whole - at the
host's speed, not the coprocessor's. Without the tag named the page says, on a line of its own, that only a
connection's start is seen. With this plugin's own rules, on the second XGS 3300 through its ports
(2026-11-22), an inspected 15 s download through a 20 Mbit/s limit: with the tag not named and the flow
maker on, **1 alert**, the connection in hardware by its tenth second, 300 Mbit/s past the pipe; with the
tag named, **16 alerts**, one a second, no flow in hardware, 19.3 of 20 Mbit/s; with the tag named and no
limit, 16 alerts at 300 Mbit/s, the connection still with the host.

With os-xgs-npu, Apply's cut drops the connections on the coprocessor first, by os-xgs-npu's own `hwdrop.py`
(5 s for it in a thread of its own, after which the pf cut goes on), and hands them back to the host after the
pf states are killed, so pf decides their frames again - on the second XGS 3300 a 300 Mbit/s connection in
hardware was dropped and released, and fell to 0 within a second of Apply. And every Apply reloads the filter,
at which os-xgs-npu takes every connection out of the coprocessor (its hook, `xgs.inc`); each goes back to it
as it carries traffic.

## What it does not do

- **Intrusion Detection's settings** - never written: its mode, its interfaces, its rules and Suricata itself
  are the owner's, on Services: Intrusion Detection. A zone is inspected only while it is on in Divert mode.
- **IPv6 inspection** - an inspected zone's IPv6 passes are not diverted (above).
- **Inspection before login, or of what goes to the firewall itself** - only what a zone's logged-in clients
  send past this firewall, and its replies.
- **Destinations before login** - a walled garden: a policy applies to a zone's logged-in clients only, the
  portal's table of them; what a client reaches before logging in is the portal's, its allowed addresses.
- **Ports** - a destination is an address, a network, an interface's network or an alias; not a port.
- **The firewall itself and the zone's own segment** - never opened, never blocked: the owner's rules decide
  what a zone's clients send to the firewall's addresses and to their segment's multicast, broadcast and
  link-local ones.
- **XGS: Settings** - never written; nor a zone kept with the host other than by the tag the owner names.
- **High availability** - the plugin's settings are not offered to XMLRPC sync.
- **dummynet and ipfw** - loaded by OPNsense's shaper reload when the first pipe is made, and left loaded
  at the removal, as OPNsense leaves them: the portal's accounting uses ipfw too.

## Not yet, and why

- **The upload that stalled in the first lab** - found and fixed, kept here for its cause. There, on the
  second XGS 3300 the upload through its 10 Mbit/s pipe on the host's path stopped after its first second -
  0.0 Mbit/s over 30 s, with the tag and with the coprocessor's flow maker off alike - while the download kept
  to its pipe. The cause was found on the XGS 136 (OPNsense 26.7.9_1, 2026-11-22), between two hosts behind
  it, with no coprocessor in the path: the upload, piped where it came in, stopped after its first 130 kB, and
  pf's debug log named the state of its way out, whose window had seen none of the upload's data, refusing the
  far end's acknowledgements (`BAD state`, the `state-mismatch` counter). With the upload pipe on the way out,
  as now, the same 10 Mbit/s upload ran at 9.65 Mbit/s for 20 s, and over IPv6 at 9.5; the download at 19.3 of
  20 Mbit/s, over IPv6 19.0. With outbound NAT on the far interface the same rule, written by hand, kept the
  upload at 9.65. A download and an upload of one client at once share its upload pipe - the download's
  acknowledgements wait in it behind the upload - and ran at about 13 and 8.5 Mbit/s. Through the second XGS
  3300's ports, with the tag named, the upload now keeps to 9.70 of 10 Mbit/s ([above](#on-an-xgs-appliance)).
- **Through the XGS 136's ports** - the coprocessor's path there, with the tag not named and named, and the
  limits through its front ports (the first lab's steps with them): not run. Their far end is the second
  XGS 3300 on the link between the two appliances, and the test PC needs a temporary route to that link
  through the XGS 136, which has not been made. Everything on the XGS 136 ran on its host's path.
- **A connection made before a filter reload runs below its limit after it** - not explained. Its rules and
  pipes are back after every reload and no second is at 0, but on the second XGS 3300 (2026-11-22) the
  download ran at 14-18.5 Mbit/s instead of 19.3 after the first reload, and on the XGS 136 (2026-11-30) at a
  mean of 16.9 instead of 19.3, the upload at 9.44 instead of 9.65; connections made after a reload keep to
  19.3. Every Apply and the installer reload the filter. On the XGS 136 the connection's pf states kept their
  rules and pipes across the reload, and the download pipe went from no drop to 33 in the 8 s after it: the
  change is in pf and dummynet on the host, and its cause has not been found.
- **A plain OPNsense** - not run: the lab's virtual machines are started from an elevated window on the
  test PC, which this lab has not had.
- **IPv6 inspection** - the plugin does not divert an IPv6 pass yet. Both appliances measured it by hand on
  2026-11-22, and the XGS 136 again on 2026-11-30: with `divert-to 8000` put on an inspected zone's IPv6 pass, the IPv6 download passed at 19.0
  Mbit/s and Suricata raised 7 alerts on it. Diverting it from the plugin's own rules is a later change.
- **Inspection through the XGS 136's ports** - with the tag not named and named: not run, for the same
  route as above.
- **Many clients behind one pipe** - not measured.
- **os-xgs-npu keeping a pf rule with a pipe with the host by itself** - the other way (`flow_exclude`
  does that today for the Traffic Shaper's own ipfw rules only, not for a pf rule's `dnpipe`): a change of
  os-xgs-npu's, with its own pull request; until then the tag.

## What is tested

**On the second XGS 3300** (OPNsense 26.7.9_1, os-xgs-npu installed), 2026-11-22, from the branch of its two
parts before the first release ([#1](https://github.com/AbdelmonemAwad/os-hotspotpolicy/pull/1), [#2](https://github.com/AbdelmonemAwad/os-hotspotpolicy/pull/2)), installed as an owner installs it - the tree piped by `git archive` to the appliance, then `install/install.sh` - before
the cut's fix and again after it. Two portal zones on lab interfaces, one with vouchers and one click-through,
their clients and the far end in vnet jails on the appliance for the host's path; for the coprocessor's path a
third zone on a front port, the test PC its logged-in client and a virtual machine behind another port the far
end, the sender on that path capped at 300 Mbit/s:

- **the install** - off, config.xml unchanged, no package added;
- **the rules as pfctl loaded them** - four pipes made (20, 20, 10 and 10 Mbit/s in dummynet), the marks, the
  pass with `dnpipe (0, 10000)` and the tag, the block, the upload's `match out ... dnpipe 10002`; no
  `rules.error`;
- **the destinations** - each zone's client reached its own policy's destination and timed out to the
  other's; a client never logged in reached nothing past the firewall; the firewall's own DNS and web GUI
  answered a zone's client as with the plugin off; its multicast and broadcast (224.0.0.251,
  239.255.255.250, 255.255.255.255, its subnet's broadcast) never counted by the plugin's pass or block;
- **the limits on the host's path** - **19.30 of 20 Mbit/s down, 9.65 of 10 up** over 15 s; a zone without
  limits 1,334 Mbit/s; IPv6 19.04 down (once 14-18, once stalled at its second second) and 9.53 up, twice -
  the client's IPv6 address put into the zone's table by hand, as the portal had not learned it; one
  client's download and upload at once 12-17 and 7.7-9.5;
- **the cut** - a TCP and a UDP stream had no second with data after Apply once their destination changed
  or was taken off. The zone-wide cut also took a connection of the test PC's on another interface, whose
  address an old portal session had left in the zone's table: fixed, so that the cut takes only connections
  made on the zone's own interfaces, and run again - the zone's stream cut, the test PC's connections kept;
- **a limit changed** from 20 to 5 Mbit/s under a running download: 4.6-4.97 Mbit/s within seconds, not cut;
- **the rest of Apply** - a second policy for a zone refused; *Disable firewall rules* on the zone: none of
  its rules, back once cleared; the plugin off under a stream: no rule, its pipes out of the model and of
  dummynet, the stream cut, and back once on; a pipe changed by hand on Firewall: Shaper kept (28.96 Mbit/s),
  left while its policy was off, then taken back: 19.3 again; an alias as a destination, then renamed: the
  zone closed, the page's note saying why; an allowed address of the zone under its policy; the tag `limit`,
  a pfctl keyword, loaded;
- **filter and shaper reloads** - a 60 s download across two filter reloads and a shaper reload: the rules
  back after each, no second at 0; after the first reload 14-18.5 Mbit/s instead of 19.3, not explained;
- **the self-update's check** - no signed release yet, said so, nothing changed;
- **through the ports** - the figures [above](#on-an-xgs-appliance): the escape with the tag not named, the
  limits with it named, the cut of a connection in hardware;
- **inspection** - Intrusion Detection off: the policy in force without inspection, its note saying why, no
  `divert-to`; on in Divert mode: no `divert-to` before an Apply here, then the IPv4 pass alone with
  `divert-to 8000`, the stream opened before cut, Suricata not restarted (the same pid), Intrusion
  Detection's settings as set; a limit and inspection on one pass: 19.3 down and 9.65 up, 16 alerts each
  way; Suricata stopped: the zone's client reached nothing past the firewall, the other zone still did, and
  again once started; a zone without inspection: 1,290 Mbit/s, 0 alerts; inspection off: no `divert-to`
  left, the stream cut once, the next Apply cut nothing; Intrusion Detection turned off, then to netmap,
  after an Apply here: the `divert-to` still in pf and the zone's client cut off past the firewall, said in
  red, until an Apply here; IPv6 as built: no `divert-to`, 19.04 Mbit/s, 0 alerts; through the ports, the
  figures [above](#on-an-xgs-appliance);
- **the removal** under a running stream: no rule, `divert-to`, pipe, section or file left, the stream cut, no
  package taken away, Intrusion Detection's settings as they were, XGS: Settings' tag left as named, as
  described. On 2026-11-29 the files installed there were checked against that branch's tip of the day, file by
  file: the same, and the same as its last tip's but for `self-update.py`; and os-xgs-npu's `verify.sh` gave 10
  passed and 0 failed.

**On the XGS 136** (OPNsense 26.7.9_1, os-xgs-npu installed), 2026-11-22, from that branch, installed the same
way, before the cut's fix: one zone on LAN with vouchers, one on a lab interface click-through, their clients
and the far end in vnet jails on the appliance - the host's path only:

- **the install** - off, no package added;
- **the rules** in their order, four pipes, no `rules.error`; each zone's client its own policy's destination
  only, a client never logged in nothing; the firewall's web GUI reached by both zones; multicast and
  broadcast never counted by the plugin's rules;
- **the limits** - the download at **19.3 of 20 Mbit/s** over 20 s. The upload stalled after its first 130
  kB: its cause found in pf and fixed here ([below](#not-yet-and-why)), then **9.65 of 10 Mbit/s** over 20 s,
  and 9.65 with outbound NAT on the far interface; IPv6 19.0 down and 9.5 up; one client's download and
  upload at once about 13 and 8.5;
- **the cut** - a download had no second with data from a second after Apply, a 5 Mbit/s UDP stream none from
  two seconds after it, and no state of it was left; a limit from 20 to 5 Mbit/s rewritten in place, not cut
  (about 4.8); a second policy refused; *Disable firewall rules*; the plugin off under a stream; the fixed tree
  installed over the old one: applied again, no connection left under the old label;
- **inspection** - the same points as on the second XGS 3300 on the host's path, Intrusion Detection off,
  Divert mode before and after an Apply here, a limit and inspection on one pass (19.3 down, 9.3-9.9 up, 16
  alerts each way), Suricata stopped, a zone without inspection (0 alerts), inspection off, Intrusion
  Detection turned off and to netmap; IPv6 as built: no `divert-to`, 19.0 Mbit/s, 0 alerts;
- **the removal** with two policies in force, inspection on and a stream running: nothing of the plugin's
  left, the stream cut, no package taken away, Intrusion Detection's settings as they were.

**On the XGS 136 again** (OPNsense 26.7.9_1, os-xgs-npu installed), 2026-11-30, after the cut's fix, from that
branch at its tip of the time (the code the second XGS 3300 ran after the fix; its last tip's but for
`self-update.py` and its test, changed after the run): the earlier install taken away with its own
`uninstall.sh` first - nothing of it left, no package taken away - then this one installed the same way, off,
config.xml unchanged; the same two zones and jails, the host's path only:

- **the rules** - the plugin's 21 in their order, four pipes (20, 20, 10 and 10 Mbit/s), no `rules.error`;
  each zone's client its own policy's destination only; **19.3 of 20 Mbit/s down and 9.65 of 10 up**;
- **filter and shaper reloads** - a 60 s download, then a 60 s upload, across two filter reloads and a shaper
  reload 10 s apart: after each the 21 rules, the upload's `match out` rule and the four pipes back, no
  `rules.error`, no second at 0. The connection made before the first reload ran below its limit after it, as
  on the second XGS 3300: the download 19.31 Mbit/s until it, then 12.8-19.3 (a mean of 16.9); the upload 9.65,
  then 8.3-9.9 (a mean of 9.44). The same download with no reload kept 19.3 with no drop
  ([above](#not-yet-and-why));
- **the cut after its fix** - with the test PC's address on another interface in the zone's table, left there
  by an old portal session: a download whose destination changed had no second with data from a second after
  Apply, a 5 Mbit/s UDP stream whose destination was taken off none from two seconds after it and no state of
  it left; no zone-wide cut, the test PC's connections on its own interface kept, and the session that ran the
  test open through all four Applies;
- **a limit changed** from 20 to 5 Mbit/s under a running download: not cut, 4.62-4.83 Mbit/s (a mean of 4.77
  over 17 s), then back to 20; *Disable firewall rules* on the zone: none of its rules, its pipes taken out,
  back once cleared; the plugin off under a stream: no rule or pipe, the stream cut, and on again 19.3;
- **the same tree installed over itself** with both policies in force and a download running: still in force,
  config.xml unchanged, the connection kept under its label, nothing cut, no second at 0;
- **inspection** - Intrusion Detection off: the policy in force without inspection, its note saying why, no
  `divert-to`; on in Divert mode: no `divert-to` before an Apply here, then the IPv4 pass alone with
  `divert-to 8000`, the stream opened before cut, Suricata not restarted (the same pid); a limit and
  inspection on one pass: 19.3 down and 9.65 up, 16 alerts each way; Suricata stopped: the zone's client
  reached nothing past the firewall and still the firewall's web GUI, the other zone still did, and again once
  started; a zone without inspection: 1,413-1,472 Mbit/s, 0 alerts; inspection off: no `divert-to` left, the
  stream cut once, the next Apply cut nothing; Intrusion Detection turned off, then to netmap, after an Apply
  here: the `divert-to` still in pf and the zone's client cut off past the firewall until an Apply here; IPv6
  as built: no `divert-to`, 19.0 Mbit/s, 0 alerts, and with `divert-to 8000` put on its pass by hand 19.0
  Mbit/s and 7 alerts;
- **the removal** with two policies in force, inspection on and a stream running: no rule, `divert-to`, pipe,
  section or file left, the stream cut, no package taken away, Intrusion Detection's settings as they were.

**Since the first release**, each release's notes say what was tried before it was published: 1.0.0, its
behaviour test on OPNsense 26.7.10 on both appliances (2026-12-02); 1.0.1, installed on the XGS 136 and the
second XGS 3300 (2026-12-06); 1.0.2, its self-check's new common part in place on the second XGS 3300
(2026-12-21), the wait for configd tried with os-pimd's self-check; 1.0.3, installed on the second XGS 3300
(2026-12-22), cron stopped while its jobs ran said after 61 seconds; 1.0.4, installed on both (2026-12-26),
looked at before and after a restart. From 1.0.1 on, the self-check counted 7/7 before and after each
([releases](https://github.com/AbdelmonemAwad/os-hotspotpolicy/releases)).

**On the XGS 136 again** (OPNsense 26.7.11), 2026-12-29, 1.0.4 and then what came since, one zone limited to 10
and 5 Mbit/s: a change another page saved while Apply waited was lost with 1.0.4 and is kept; rules pf
refused are said in red, with the rules of before still in force, where 1.0.4 said "Nothing to change."; the
pipes followed the limit from 10 to 11 Mbit/s and back; Apply without configd, or on a page that had lost the
firewall, says that no answer could be read. No client had traffic through the zone meanwhile.

**Away from an appliance**, from that branch, on 2026-11-22 and again at its tip on 2026-11-30, and since
then by the checks workflow at every change - the checks, run under Python 3.14, PHP 8.5 and node 24
(the first on 2026-11-20); the counts below are those of the checks on main at 1.0.3 (2026-12-22):

- **the rules and the pipes** - `tools/test-rules.php`, 103 checks: config.xml read as OPNsense hands it over,
  one row or many or none, the firewall's own addresses among it; a limit's bounds; each kind of destination
  and each refusal - the firewall itself, an interface's address of it, its own address typed, a /0
  network, a port alias, a name that is none - and a list's own faults; a pipe's fingerprint and fields;
  every way Apply plans the pipes - new, the same, a limit changed, edited by hand and kept, kept while its
  policy is off, taken back, gone and made again, not needed, the owner's by a reference or by its origin, a
  policy gone, the plugin off, the removal; and the rules - none while off, the marks as match rules that
  decide nothing (everything past the firewall, each destination, the zone's own segment last with its
  device's broadcast), a pass per destination and family for its mark, `any` a pass per family, the block of
  what is still marked past the firewall, the download pipe as `dnpipe (0, down)` and the upload's on the way
  out, a match rule per zone interface and family received-on it for the tag (the interface alone without
  one), the
  tag quoted and only on a pass with a pipe, a pfctl keyword as the tag, a pipe off or gone left out, the
  labels and what changes them, a zone off, gone, without its rules or taken, a policy closed, priority 1000;
  and inspection - Intrusion Detection read as its model holds it, each IPv4 pass of an inspected policy
  given `divert-to 8000` only while it is on in Divert mode and as without inspection otherwise, no IPv6 pass
  diverted, why it waits said, the tag on an inspected pass with or without a pipe, the IPv4 labels changed by
  inspection alone and the IPv6 ones as they were, no mark and no block diverted, nothing for a policy not in
  force;
- **the firewall hook** - `tools/test-firewall-hook.py`, 41 checks: every rule registered through
  `registerFilterRule()` on OPNsense 26.7, 26.7.3 to 26.7.8 and 27.1 as 26.7.8 announces it, nothing while
  off, without the library or when a rule is refused, an inspected policy's IPv4 passes with `divert-to 8000`
  in Divert mode, its IPv6 ones without, and none in another mode; and what the rules do by pf's own way of
  choosing to
  a packet from each kind of host to each kind of destination - an allowed one passed with its family's
  download pipe and the tag and through its upload pipe on the way out, nothing else's way out piped, any other past the firewall blocked, the firewall's own addresses inside an allowed
  network and the zone's own multicast, broadcast and link-local addresses (with a list, with `any`, with a
  listed network that holds them) **never decided by the plugin's rules**, anyone else's traffic not touched;
- **the rules as OPNsense writes them** - `tools/test-render.php`, 20 checks: the same rules turned into pf's
  text by OPNsense's own `Rule.php` and `FilterRule.php`, those of opnsense/core 26.7.9 (fetched by the
  checks at that tag) and of the 26.7 tree the project keeps: no rule commented out, the marks as `match`
  rules neither quick nor logged, the zone's segment a line an entry with `(igb2:broadcast)`, each keyword
  where it belongs, `dnpipe (0, 10000)`, `match out inet from {any} to {any} received-on igb2 tagged
  "hotspot_limit" dnpipe 10002`, `tag "limit"`, an alias as its macro, an interface's network as pf's
  dynamic one, `dnpipe (0, 10000) divert-to 8000` on an inspected IPv4 pass,
  its IPv6 pass with the tag and no `divert-to`, `tag "hotspot_limit" ... divert-to 8000` on one without a
  limit, no mark and no block diverted;
- **Apply and the page's status** - `tools/test-apply.php`, 48 checks: `apply.php` and `status.php` with
  stand-ins of OPNsense's models, configd, pfctl and dnctl - four pipes made and recorded, saved once, the
  shaper reloaded, Apply again changing nothing, a limit changed in place, a pipe by hand kept and taken
  back, kept while its policy is off, a limit cleared out of the model with its numbers left for after the
  filter reload, carried to the next Apply, a pipe dummynet does not hold failing the Apply, a refusal saving
  nothing, a save that fails and a configuration that cannot be read answered, the removal's steps; the
  status of each policy, applied or not, its clients, its pipes by hand, the tag against XGS: Settings', a
  configuration that cannot be read; inspection as pf's rules hold it - waiting with Intrusion Detection off,
  turned on in Divert mode and not diverted before the next Apply, on once pf's rules divert the zone,
  Suricata running, not running or not known through a stand-in pgrep that is asked only when a policy wants
  inspection, not known while pf's rules cannot be read, and a zone pf still diverts after Intrusion
  Detection is turned off or out of Divert mode - asked or no longer asked - said as closed and counted, never
  as waiting; Apply's note for a policy whose inspection waits; the policies switched off by the self-check:
  none in force, none waiting for an Apply, as pf's rules show it while the switch is not done yet;
- **the cut** - `tools/test-cut.py`, 39 checks: pf's states as OPNsense 26.7 prints them
  (`tools/fixtures/states-26.7.txt`, every address a documentation one) held by a stand-in pfctl that kills
  them as pf does, `-M` among it; the firewall's addresses and broadcast ones from ifconfig; each kind of
  connection cut or kept, a changed zone's and a closed one's, one of its table's addresses on another
  interface kept, and after the cut no state of a cut connection left on any interface - a UDP one's way
  out, a way back made from the far end's side; in
  hardware first and handed back through a stand-in of os-xgs-npu's `hwdrop.py`, a hardware step past its
  deadline, without it; the wait for pf, and a cut whose rules never come; dummynet's leftovers deleted
  after the kills unless a rule names them; the removal's `--all`, nothing to go by;
- **the model** - `tools/test-model.php`, 24 checks: each refusal on its field, the firewall's own address
  typed, a zone's second policy wherever the changed one stands, a policy not changed not judged again, the
  model's XML in step with the library, inspection off by default;
- **the page's API** - `tools/test-mvc.php`, 26 checks: Apply's order, nothing after a failed first step,
  the grid's fields with inspection among them, taking back with its id quoted, a save that cannot touch a policy's record of its pipes, an answer that is
  no object;
- **the page's script** - `tools/test-page.py`, 44 checks, under node with a stand-in jQuery: the cards and
  the fifth, each quiet line, the self-check's above the tabs, the formatters, the inspection card - Suricata running, not running, not known,
  waiting for Divert mode or for the next Apply, red for a zone still diverted - and its lines, the red one for
  that zone, on the coprocessor with the tag named or not, nothing of it while the plugin is off, the grid's
  inspection column in each state, taking back, Apply, that nothing on the page says an upload
  limit holds and no string the GUI shows that any limit or pipe holds;
- **the installation** - `tools/test-install.py`, 33 checks, in a temporary root: every file laid down with
  its mode and taken away, the menu, nothing copied with a syntax error, Apply's order and its stop, the
  removal's order while the scripts are there, nothing done in an upgrade, every configd action asked for
  there;
- **how a release is laid down** (2026-12-27) - `tools/test-copy-files.py`, 41 checks: each file whole, by a
  rename, and none of them where the disk has no room for all; the release keys it holds and no other; and what
  the package's removal takes of a release installed over it;
- **the self-update** - `tools/test-self-update.py`, 67 checks: os-blocklists' 45, and 22 for a repository
  with no release, said as none, not as a failure;
- **the strings** - `tools/check-strings.py`: each of the 123 strings the GUI shows is in `source.json`, and
  all 123 have their Arabic in opnsense-arabic;
- **the self-check** (since 2026-12-02) - `tools/test-selfcheck.py`, 28 checks: the policies' rules as
  OPNsense 26.7 writes them passing, and failing where a pipe or a `divert-to` is dropped; pf's states read
  as the cut reads them, a warning; the part in use only while the plugin is on; a filter reload that was not
  done tried again, then an error; a rule left behind found; and
  `tools/test-selfcheck-core.py`, 264 checks of the self-check's common part, written here by os-xgs-npu's
  self-check kit;
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), `php -l`,
  `py_compile` and pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, the copyright
  line; and, by hand, the page kit (kit).

On 2026-12-27, away from an appliance, those checks again with what came since:

- `tools/test-apply.php`, 55 checks: config.xml locked once, before anything of it is read - Apply, the
  switching off and the removal each keep what another page saved after they began; each part of the
  shaper's reload, its two templates among them, said where it did not answer OK;
- `tools/test-mvc.php`, 35 checks: a filter reload that ended in an error or gave no answer, a cut that
  failed, gave no answer or found the old rules still in pf, each a failed Apply with its own words, the cut
  made all the same; a policy's record of its pipes read under OPNsense's lock when the policy is saved;
- `tools/test-page.py`, 48 checks: what the cut noted, what failed and an answer that did not come said
  under Apply; and the page's explanations giving what the lab measured, with only the line for a firewall
  without os-xgs-npu saying that is not measured yet;
- `tools/check-strings.py`: each of the 124 strings the GUI shows is in `source.json`, and all 124 have their
  Arabic in opnsense-arabic (2026-12-29).

Not tested: a plain OPNsense and the XGS 136's ports (above); in the checks,
OPNsense's models themselves - the tests give stand-ins of them - pfctl and Suricata themselves: the rules
are checked as OPNsense writes them, and pfctl loaded them, printed their `divert-to` and Suricata inspected
what they diverted in the lab on both appliances; the page's look, which is seen, not checked.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-hotspotpolicy`. Install one of
its signed [releases](https://github.com/AbdelmonemAwad/os-hotspotpolicy/releases):

- **From XGS: Updates**, where [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) is installed: its
  *Plugins* tab lists the plugin with its latest release, and **Install** takes that release only as signed
  with the project's release key, and runs the installer it carries.
- **By hand**, anywhere else: take three files of the latest release - `os-hotspotpolicy-<tag>.tar.gz`,
  `release.json` and `release.json.sig` - and the release key's public half, `xgs-release-key-13ed7f86.pub`,
  from this repository's `src/opnsense/scripts/hotspotpolicy/release-keys/` (its fingerprint is on
  [Is your copy official?](https://npuforge.org/official/#signed-releases)). In the folder that holds them,
  as root:

  ```sh
  openssl pkeyutl -verify -pubin -inkey xgs-release-key-13ed7f86.pub -rawin -in release.json -sigfile release.json.sig
  sha256 os-hotspotpolicy-<tag>.tar.gz
  tar -xzf os-hotspotpolicy-<tag>.tar.gz -C /root
  sh /root/os-hotspotpolicy-<tag>/install/install.sh
  ```

  Run the last two lines only when OpenSSL answers "Signature Verified Successfully" and `sha256` prints the
  digest that `release.json` gives as `sha256` - the checks an update makes.
- **From the release's package**, `os-hotspotpolicy-<version>.pkg`, with `pkg add`. The release key does
  not sign the package; GitHub signs it as a file of the release, and
  `gh release verify-asset <tag> os-hotspotpolicy-<version>.pkg -R AbdelmonemAwad/os-hotspotpolicy` checks
  it. `release.yml` builds it in a FreeBSD virtual machine for each release, as os-blocklists does.

The installer checks the PHP with `php -l` and the Python with `py_compile` before anything is copied,
copies `src/` onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Services:
Captive Portal without) and runs the page's Apply: off by default, so nothing is registered and no pipe is
made until it is turned on in Settings and applied. Safe to run again: the settings in config.xml and the
pipes are kept, and a policy in force is applied again on the new code. Where the disk has no room for the
new files, the ones before stay as they were.

Installed by its installer, it is removed by the `install/uninstall.sh` in the tree of the release
installed, `sh /root/os-hotspotpolicy-<tag>/install/uninstall.sh`; installed from the package, by
`pkg delete os-hotspotpolicy`. Either removes it as described under [What it does](#what-it-does): the
configuration as it was before the plugin.

### Building from main (development, unsigned)

`main` is not a release, and nothing signs it. To try it, from a checkout of this repository, on the
firewall, as root: `sh install/install.sh`, removed again by `sh install/uninstall.sh`; or build a package
from the checkout with `tools/make-package.sh`.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its *Plugins*
tab, where an os-xgs-npu that lists this plugin is installed (0.2.0-alpha.2 or later), or by running
`/usr/local/opnsense/scripts/hotspotpolicy/self-update.py` (`check` to ask). A release is installed only as
signed with the project's release key (`release.json` and its Ed25519 signature, the public key in `release-keys/`), only
forward, by the `install/install.sh` it carries. No cron entry runs it. Where no release is published, a
check says "no release is published yet" (status `none`), not a failure.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where pf alone carries every connection. OPNsense's own Services: Captive Portal, Firewall: Rules and Firewall: Shaper are left as they are: the plugin adds rules beside them and pipes among the Shaper's own.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Hotspot Policy looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl hotspotpolicy selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `hotspotpolicy`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Zone policies | No rule of a zone's policy is registered, and Apply's cut cuts nothing: the zones' clients are decided by the captive portal's own rules and the owner's, as before the plugin. The page says so above its tabs, and shows no policy in force. | The policies' rules as OPNsense's own classes write them (each mark, pass and block still on its zone's interface and table, with its pipe and its inspection), the firewall class they are registered with, and the Traffic Shaper, which loads their pipes at every start of the filter: its class, and its and IPFW's templates. |

Also looked at, each a warning in the system log that switches nothing off: pf's states read as the cut at
Apply reads them (`states-read`), and what an Apply alone uses of OPNsense's: the actions that write
the shaper's and IPFW's templates and reload them, and the filter's reload.

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-hotspotpolicy/selfcheck.json`. It cannot see what no file and no command shows - how OPNsense
behaves with real traffic - which os-xgs-npu's behaviour tests look at on a lab appliance before a release
reaches anyone.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
