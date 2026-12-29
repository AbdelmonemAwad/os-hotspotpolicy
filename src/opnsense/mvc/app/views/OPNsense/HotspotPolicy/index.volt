{#
 # SPDX-License-Identifier: BSD-2-Clause
 # Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 # Origin: os-hotspotpolicy (https://github.com/AbdelmonemAwad/os-hotspotpolicy). These lines bind
 # every copy of this file and every work made from it or from any part of it, whole or in excerpt:
 # a port, a translation into any human or programming language, a rewording, a restructuring or a
 # rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 # produces with this file or any part of it as its input. Each such work keeps these lines and the
 # BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 # rewording these lines, or presenting such a work without them, infringes the author's copyright.
 #
 # Services: Captive Portal: Zone Policy (XGS: Hotspot Policy when os-xgs-npu is installed) - one policy for
 # each captive portal zone: where its logged-in clients may go past this firewall and how fast each of them
 # may download and upload, whether Suricata inspects it, what of it is in force, and the settings.
 #}

<style>
    /* KIT-CSS-BEGIN */
    .xgs-cards { display: flex; flex-wrap: wrap; gap: 12px; padding: 15px; }
    .xgs-cards.xgs-top { padding: 0 0 15px; }
    .xgs-card { flex: 1 1 200px; min-width: 190px; border: 1px solid rgba(128, 128, 128, 0.25);
                border-inline-start: 4px solid #9e9e9e; border-radius: 3px; padding: 10px 14px;
                background-color: rgba(128, 128, 128, 0.04); }
    .xgs-card.ok { border-inline-start-color: #5cb85c; }
    .xgs-card.warn { border-inline-start-color: #f0ad4e; }
    .xgs-card.bad { border-inline-start-color: #d9534f; }
    .xgs-card .k { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; opacity: 0.6; }
    .xgs-card .v { font-size: 19px; font-weight: 600; line-height: 1.3; margin: 2px 0; }
    .xgs-card .s { font-size: 12px; opacity: 0.7; }
    .xgs-card .fa { opacity: 0.35; float: inline-end; font-size: 18px; margin-top: 2px; }
    .xgs-head { padding-top: 5px; padding-bottom: 5px; font-size: 16px; }
    /* KIT-CSS-END */
    /* A grid whose columns fill the width shows a one-pixel sideways bar when no vertical one takes
       the difference; wide screens never need to scroll it sideways. */
    @media (min-width: 768px) {
        #grid-policies .tabulator-tableholder { overflow-x: hidden; }
    }
    .hp-note { padding: 0 15px 10px; }
    .hp-foot { padding: 0 15px 15px; }
    .hp-quiet > span { display: block; }
    /* the tab's one line of context; its full help switch at the end of the line */
    .hp-bar { padding: 10px 15px; }
    .hp-bar .pull-right > * { margin-inline-start: 6px; }
</style>

<script>
    $(document).ready(function () {
        /* KIT-JS-BEGIN */
        /* A string as OPNsense's API and Volt's lang._() hand it over - escaped - made plain for .text(). */
        function plain(value) {
            return $('<textarea/>').html(value === null || value === undefined ? '' : String(value)).text();
        }

        /* One card: cls '' (grey, no judgement), 'ok', 'warn' or 'bad'; icon a Font Awesome name. */
        function card(cls, icon, key, value, sub) {
            return $('<div class="xgs-card"/>').addClass(cls)
                .append($('<i class="fa"/>').addClass(icon))
                .append($('<div class="k"/>').text(plain(key)))
                .append($('<div class="v"/>').text(plain(value)))
                .append($('<div class="s"/>').text(plain(sub || ' ')));
        }

        /* Until the first reading: the same cards, their keys, and an ellipsis for every value. */
        function cards_wait(target, keys) {
            $(target).empty();
            $.each(keys, function (i, key) {
                $(target).append(card('', 'fa-ellipsis-h', key, '…', ''));
            });
        }

        /* The selected tab kept in the address, as on OPNsense's own tabbed pages. */
        function keep_tab() {
            if (window.location.hash !== '') {
                $('a[href="' + window.location.hash + '"]').tab('show');
            }
            $('.nav-tabs a').on('shown.bs.tab', function (e) {
                history.pushState(null, null, e.target.hash);
            });
        }
        /* KIT-JS-END */

        /* a part the self-check has switched off (selfcheck.py), or whose switch is not done yet: said above the tabs,
           whichever is open */
        function say_held(target, part, how) {
            $(target).text(!how ? '' : plain(part) + ': ' + plain(how === 'late' ?
                "{{ lang._('not yet switched off, or on again, by the self-check: something it relies on in OPNsense changed. It is tried every hour, and at the next boot or update; until then it may be as it was.') }}" :
                "{{ lang._('switched off by the self-check: something it relies on in OPNsense changed. It is switched on again when a later check passes: every hour, and at the next boot or update.') }}")).toggle(!!how);
        }

        /* the last status read, and each policy's entry of it by its uuid */
        let status = null;
        let entries = {};

        const states = {
            'in_force': "{{ lang._('in force') }}",
            'plugin_off': "{{ lang._('off') }}",
            'off': "{{ lang._('off') }}",
            'held': "{{ lang._('off') }}",
            'zone_missing': "{{ lang._('its zone is no longer there') }}",
            'zone_off': "{{ lang._('its zone is off') }}",
            'zone_no_rules': "{{ lang._('nothing registered: its zone has Disable firewall rules set') }}",
            'zone_taken': "{{ lang._('another policy has its zone') }}",
            'empty': "{{ lang._('none of its destinations can be named: its clients reach nothing past this firewall') }}"
        };
        /* a policy's inspection, as status.php reads it from pf: on, pending, diverting, why it waits, or not known */
        const inspections = {
            'on': "{{ lang._('IPv4 handed to Suricata') }}",
            'pending': "{{ lang._('handed to Suricata at the next Apply') }}",
            'diverting': "{{ lang._('its rules still hand it to Suricata, which is not in Divert mode: Apply') }}",
            'ids_off': "{{ lang._('waits: Intrusion Detection is off') }}",
            'ids_mode': "{{ lang._('waits: Intrusion Detection is not in Divert mode') }}",
            'unknown': "{{ lang._('not known: pf\'s rules could not be read') }}"
        };
        const reasons = {
            'self': "{{ lang._('an address of this firewall') }}",
            'zero': "{{ lang._('every address') }}",
            'port': "{{ lang._('an alias of ports') }}",
            'unknown': "{{ lang._('not found') }}"
        };

        function count(n) {
            return n === null || n === undefined || n === '' ? '-' : Number(n).toLocaleString();
        }

        function when(ts) {
            return ts ? new Date(ts * 1000).toLocaleString() : '-';
        }

        /* the text of one entry of the API's, as the grid writes it: HTML-escaped */
        function escaped(value) {
            return $('<div/>').text(plain(value)).html();
        }

        /*
         * Four cards: the policies in force, the zones' clients now, the pipes changed by hand, the last
         * Apply. A fifth where os-xgs-npu is installed and a policy in force has a limit: whether XGS:
         * Settings names the tag that keeps those connections with the host. And one where a policy in force
         * asks for inspection: how many zones pf hands to Suricata now, and whether it runs.
         */
        function draw(data) {
            status = data;
            entries = {};
            $.each((data && data.policies) || [], function (i, p) {
                entries[p.uuid] = p;
            });
            const $cards = $('#hp-cards').empty();
            say_held('#hp-held', "{{ lang._('Zone policies') }}", data && data.selfcheck);
            if (!data || !data.counts) {
                $cards.append(card('bad', 'fa-wifi', "{{ lang._('Hotspot Policy') }}", "{{ lang._('Status could not be read.') }}",
                    data && data.errors ? data.errors.join(' ') : ''));
                $.each(['hp-off', 'hp-alone', 'hp-kept', 'hp-untagged', 'hp-notag', 'hp-upload', 'hp-pending', 'hp-byhand',
                    'hp-orphans', 'hp-pf', 'hp-ids', 'hp-diverting', 'hp-suricata', 'hp-inspect-start', 'hp-inspect-kept'], function (i, id) {
                    $('#' + id).toggle(false);
                });
                return;
            }
            const c = data.counts;
            const on = !!data.enabled;
            $cards.append(card(!on ? '' : (c.in_force ? 'ok' : 'warn'), 'fa-wifi', "{{ lang._('Policies in force') }}",
                on ? count(c.in_force) : "{{ lang._('off') }}",
                on ? count(data.zones) + ' ' + "{{ lang._('zones on in Captive Portal') }}" : "{{ lang._('nothing in force') }}"));
            $cards.append(card('', 'fa-users', "{{ lang._('Clients now') }}", on ? count(c.clients) : '-',
                "{{ lang._('logged in, in the zones with a policy') }}"));
            $cards.append(card(c.by_hand ? 'warn' : '', 'fa-hand-paper-o', "{{ lang._('Pipes changed by hand') }}", count(c.by_hand),
                c.by_hand ? "{{ lang._('kept as they are until taken back') }}" : "{{ lang._('none') }}"));
            const last = (data.last && data.last.apply) || null;
            const cut = (data.last && data.last.cut) || null;
            $cards.append(card(last && last.status === 'failed' ? 'bad' : '', 'fa-check', "{{ lang._('Last Apply') }}",
                last ? when(last.at) : "{{ lang._('not yet') }}",
                cut && cut.cut !== null && cut.cut !== undefined ? count(cut.cut) + ' ' + "{{ lang._('connections cut') }}" : ''));
            const xgs = data.xgs || {};
            if (on && xgs.installed && c.limits) {
                $cards.append(xgs.named ?
                    card('ok', 'fa-microchip', "{{ lang._('Limits in hardware') }}", "{{ lang._('kept with the host') }}",
                        "{{ lang._('XGS: Settings names the tag') }}" + ' ' + data.tag) :
                    card('bad', 'fa-microchip', "{{ lang._('Limits in hardware') }}", "{{ lang._('not held') }}",
                        "{{ lang._('measured: 3.6 Gbit/s up and 4.0 Gbit/s down through 10 and 20 Mbit/s limits, on an XGS 3300') }}"));
            }

            const ids = data.ids || {};
            const asked = (c.inspected || 0) + (c.inspect_waits || 0) + (c.inspect_pending || 0) + (c.diverting || 0);
            if (on && asked) {
                if (c.diverting) {
                    $cards.append(card('bad', 'fa-shield', "{{ lang._('Zones inspected') }}", count(c.inspected),
                        "{{ lang._('Intrusion Detection is not on in Divert mode') }}"));
                } else if (!c.inspected) {
                    $cards.append(card('warn', 'fa-shield', "{{ lang._('Zones inspected') }}", count(0),
                        c.inspect_pending ? "{{ lang._('handed to Suricata at the next Apply') }}" :
                            "{{ lang._('Intrusion Detection is not on in Divert mode') }}"));
                } else {
                    $cards.append(card(ids.running === true ? 'ok' : (ids.running === false ? 'bad' : ''), 'fa-shield',
                        "{{ lang._('Zones inspected') }}", count(c.inspected),
                        ids.running === true ? "{{ lang._('Suricata is running') }}" : (ids.running === false ?
                            "{{ lang._('Suricata is not running') }}" : "{{ lang._('whether Suricata runs is not known') }}")));
                }
            }

            $('#hp-off').toggle(!on);
            $('#hp-alone').toggle(on && !xgs.installed);
            $('#hp-kept').toggle(on && !!xgs.installed && !!xgs.named && c.limits > 0);
            $('#hp-kept-help').text(plain(
                "{{ lang._('os-xgs-npu is installed: the connections of a zone with a limit carry the tag %s, which XGS: Settings names in Never offloaded by a rule\'s tag, so they stay with the host, where pf\'s pipes see them. In the lab on an XGS 3300 a download through a 20 Mbit/s limit kept to 19.4 Mbit/s, an upload through a 10 Mbit/s limit to 9.7.') }}"
            ).replace('%s', data.tag));
            $('#hp-untagged').toggle(on && !!xgs.installed && !xgs.named && !!data.tag && c.limits > 0).text(plain(
                "{{ lang._('os-xgs-npu is installed and XGS: Settings does not name the tag %s in Never offloaded by a rule\'s tag: a connection the coprocessor takes over leaves its limit behind. Name it there; this plugin never changes XGS: Settings.') }}"
            ).replace('%s', data.tag));
            $('#hp-notag').toggle(on && !!xgs.installed && !data.tag && c.limits > 0);
            $('#hp-upload').toggle(on && c.uploads > 0);
            $('#hp-pending').toggle(on && c.pending > 0 || !on && c.pending > 0);
            $('#hp-byhand').toggle(c.by_hand > 0);
            $('#hp-orphans').toggle(data.orphans > 0);
            $('#hp-pf').toggle(on && data.pf === false);
            $('#hp-ids').toggle(on && c.inspect_waits > 0);
            $('#hp-diverting').toggle(c.diverting > 0);
            $('#hp-suricata').toggle(on && c.inspected > 0 && ids.running === false);
            $('#hp-inspect-start').toggle(on && c.inspected > 0 && !!xgs.installed && !xgs.named);
            $('#hp-inspect-kept').toggle(on && c.inspected > 0 && !!xgs.installed && !!xgs.named);
            $('#hp-inspect-kept-help').text(plain(
                "{{ lang._('Inspected zones\' connections carry the tag %s too, which XGS: Settings names, so they stay with the host, where Suricata sees them whole.') }}"
            ).replace('%s', data.tag));
        }

        function refresh() {
            ajaxGet('/api/hotspotpolicy/service/status', {}, function (data) {
                draw(data);
                $('#grid-policies').bootgrid('reload');
            });
        }

        /* the line beside a grid that says why it is empty, shown only while it is */
        function empty_line(target, empty, text) {
            $(target).text(plain(text)).toggle(!!empty);
        }

        /* the same line decided from the grid's own answer each time it loads - after an add or a delete
           too - and not shown when a search phrase found nothing, or when the answer is not a list of rows
           (a call that failed). Policies are listed on or off, so the line does not say off. */
        function empty_by_grid(target, text) {
            let phrase = '';
            return {
                requestHandler: function (request) {
                    phrase = request && request.searchPhrase ? String(request.searchPhrase) : '';
                    return request;
                },
                responseHandler: function (response) {
                    const rows = response && Array.isArray(response.rows) ? response.rows : null;
                    empty_line(target, !phrase && rows !== null && !rows.length, text);
                    return response;
                }
            };
        }

        /* The grid's rows are built by the API controller, which escapes what it returns; what comes from the
           status read is escaped here. */
        $('#grid-policies').UIBootgrid({
            search: '/api/hotspotpolicy/settings/search_policies',
            get: '/api/hotspotpolicy/settings/get_policy/',
            set: '/api/hotspotpolicy/settings/set_policy/',
            add: '/api/hotspotpolicy/settings/add_policy/',
            del: '/api/hotspotpolicy/settings/del_policy/',
            toggle: '/api/hotspotpolicy/settings/toggle_policy/',
            commands: {
                reclaim: {
                    method: function () {
                        const uuid = $(this).data('row-id');
                        BootstrapDialog.confirm({
                            title: "{{ lang._('Take back its pipes') }}",
                            message: "{{ lang._('Pipes of this policy changed by hand in Firewall: Shaper are made again as the policy says, under new numbers, and the policy is applied; its other pipes are not touched.') }}",
                            type: BootstrapDialog.TYPE_WARNING,
                            btnOKLabel: "{{ lang._('Take back') }}",
                            callback: function (yes) {
                                if (yes) {
                                    ajaxCall('/api/hotspotpolicy/service/reclaim/' + uuid, {}, function (data) {
                                        said($('#hp-policies-result'), data);
                                        refresh();
                                    });
                                }
                            }
                        });
                    },
                    classname: 'fa fa-fw fa-undo',
                    title: "{{ lang._('Take back its pipes') }}",
                    sequence: 300
                }
            },
            options: Object.assign(empty_by_grid('#hp-policies-empty', "{{ lang._('No policy yet: add one for a captive portal zone with the + button, then Apply.') }}"), {
                formatters: {
                    destinations: function (column, row) {
                        const p = entries[row.uuid];
                        let out = '<span dir="ltr">' + row.destinations + '</span>';
                        const skipped = p && p.skipped ? Object.keys(p.skipped) : [];
                        if (skipped.length) {
                            out += ' <span class="text-warning">' + "{{ lang._('left out:') }}" + ' ' + $.map(skipped, function (entry) {
                                return '<span dir="ltr">' + escaped(entry) + '</span> (' + (reasons[p.skipped[entry]] || reasons.unknown) + ')';
                            }).join(', ') + '</span>';
                        }
                        return out;
                    },
                    inspect: function (column, row) {
                        const p = entries[row.uuid];
                        const now = p && p.inspect ? p.inspect : null;
                        // a zone still diverted is said even where inspection is no longer asked: it is closed
                        if (row.inspect !== '1' && now !== 'diverting') {
                            return '<span class="text-muted">-</span>';
                        }
                        if (!now) {
                            return "{{ lang._('asked') }}";
                        }
                        const cls = now === 'on' ? 'text-success' : (now === 'diverting' ? 'text-danger' : 'text-warning');
                        return '<span class="' + cls + '">' + (inspections[now] || escaped(now)) + '</span>';
                    },
                    limit: function (column, row) {
                        const value = row[column.id];
                        return value ? '<span dir="ltr">' + value + ' Mbit/s</span>' : '<span class="text-muted">-</span>';
                    },
                    state: function (column, row) {
                        const p = entries[row.uuid];
                        if (!status || !p) {
                            return '<span class="text-muted">-</span>';
                        }
                        const cls = {'in_force': 'text-success', 'plugin_off': 'text-muted', 'off': 'text-muted', 'empty': 'text-danger'}[p.state] ||
                            'text-warning';
                        let out = '<span class="' + cls + '">' + (states[p.state] || escaped(p.state)) + '</span>';
                        if (p.applied === false) {
                            out += ' <span class="text-warning">' + "{{ lang._('not applied yet') }}" + '</span>';
                        }
                        if (p.state === 'in_force' && p.clients !== null && p.clients !== undefined) {
                            out += ' <span class="text-muted">' + count(p.clients) + ' ' + "{{ lang._('clients') }}" + '</span>';
                        }
                        const byhand = $.map(p.pipes || {}, function (pipe) {
                            return pipe.state === 'by_hand' || pipe.state === 'off' ? String(pipe.number) : null;
                        });
                        if (byhand.length) {
                            out += ' <span class="text-warning">' + "{{ lang._('pipes changed by hand:') }}" + ' ' + byhand.join(', ') + '</span>';
                        }
                        return out;
                    }
                }
            })
        });

        $('#refreshAct').click(function () {
            refresh();
        });

        /* what Apply did, a line a change, under the button it was asked from: the cut's own lines with it - what
           it could not read, rules pf did not come to hold - and in red where a step was not done or no answer
           came */
        function said($result, data) {
            const ok = !!data && data.status === 'ok';
            const cut = (data && data.cut) || {};
            const lines = [];
            $.each([data || {}, cut], function (i, part) {
                $.each(['changes', 'notes', 'warnings', 'errors'], function (k, list) {
                    if (Array.isArray(part[list])) {
                        lines.push.apply(lines, part[list]);
                    }
                });
            });
            if (cut.status === 'ok' && cut.cut) {
                lines.push(count(cut.cut) + ' ' + "{{ lang._('connections cut') }}");
            }
            $result.attr('class', ok ? 'text-muted' : 'alert alert-danger')
                .text(plain(lines.length ? lines.join(' · ') : (ok ? "{{ lang._('Nothing to change.') }}" :
                    "{{ lang._('No answer could be read.') }}"))).show();
        }

        /* Apply: the pipes, the filter, the cut (reconfigure); from Settings the settings saved first */
        function apply($button, $progress, $result, save) {
            $button.prop('disabled', true);
            $progress.addClass('fa fa-spinner fa-pulse');
            const done = function () {
                $progress.removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
            };
            const go = function () {
                ajaxCall('/api/hotspotpolicy/service/reconfigure', {}, function (data) {
                    done();
                    said($result, data);
                    refresh();
                });
            };
            if (save) {
                saveFormToEndpoint('/api/hotspotpolicy/settings/set', 'frm_general', go, false, done);
            } else {
                go();
            }
        }

        mapDataToFormUI({'frm_general': '/api/hotspotpolicy/settings/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
        });
        $('#applyAct').click(function () {
            apply($(this), $('#frm_general_progress'), $('#hp-result'), true);
        });
        $('#applyPoliciesAct').click(function () {
            apply($(this), $('#hp-policies-progress'), $('#hp-policies-result'), false);
        });

        cards_wait('#hp-cards', ["{{ lang._('Policies in force') }}", "{{ lang._('Clients now') }}", "{{ lang._('Pipes changed by hand') }}",
            "{{ lang._('Last Apply') }}"]);
        refresh();
        keep_tab();
    });
</script>

<div class="xgs-cards xgs-top" id="hp-cards"></div>
<div class="text-muted clearfix hp-quiet" style="padding: 0 0 10px;">
    <button id="refreshAct" class="btn btn-default btn-xs pull-right" type="button" title="{{ lang._('Refresh') }}"><i class="fa fa-fw fa-refresh"></i></button>
    <span id="hp-off" style="display: none;">{{ lang._('Hotspot Policy is off: no rule and no pipe of it is in force.') }}</span>
    {# what os-xgs-npu changes is an explanation: shown with full help, the one that holds here #}
    <span id="hp-alone" style="display: none;"><span class="hidden" data-for="help_for_page">{{ lang._('Without os-xgs-npu pf alone carries the traffic: every connection its zone\'s rules let through goes through its pipes; not measured with this plugin yet.') }}</span></span>
    <span id="hp-kept" style="display: none;"><span id="hp-kept-help" class="hidden" data-for="help_for_page"></span></span>
    <span id="hp-untagged" class="text-danger" style="display: none;"></span>
    <span id="hp-notag" class="text-danger" style="display: none;">{{ lang._('No tag is set in Settings: on the coprocessor a limited connection leaves its limit behind.') }}</span>
    <span id="hp-upload" style="display: none;"><span class="hidden" data-for="help_for_page">{{ lang._('An upload limit acts on the upload\'s way out of this firewall. A client\'s download sends its acknowledgements through the same pipe, so while it downloads and uploads at once both run below their limits: about 13 of 20 Mbit/s down and 8.5 of 10 up in the lab on an XGS 136.') }}</span></span>
    <span id="hp-pending" class="text-warning" style="display: none;">{{ lang._('Changes are saved that are not applied yet: Apply puts them in force.') }}</span>
    <span id="hp-byhand" class="text-warning" style="display: none;">{{ lang._('Pipes changed by hand in Firewall: Shaper are kept as they are and named in their policy\'s row, until its command takes them back.') }}</span>
    <span id="hp-orphans" class="text-warning" style="display: none;">{{ lang._('Pipes of this plugin\'s that no policy needs any more are in Firewall: Shaper: Apply takes them out.') }}</span>
    <span id="hp-pf" class="text-warning" style="display: none;">{{ lang._('pf\'s rules could not be read: whether each policy is in force is not known.') }}</span>
    <span id="hp-ids" class="text-warning" style="display: none;">{{ lang._('A policy asks for inspection and Intrusion Detection is not on in Divert mode: pf\'s rules for its zone hand nothing to Suricata, so the zone is not inspected. Turn Intrusion Detection on in Services: Intrusion Detection: Administration with Divert (IPS) as its mode, then Apply here; this plugin never changes it.') }}</span>
    <span id="hp-diverting" class="text-danger" style="display: none;">{{ lang._('A zone\'s rules still hand its traffic to Suricata, and Intrusion Detection is not on in Divert mode now: the zone\'s clients reach nothing past this firewall over IPv4 until you Apply here. Intrusion Detection\'s own Apply does not load the firewall\'s rules again.') }}</span>
    <span id="hp-suricata" class="text-danger" style="display: none;">{{ lang._('Suricata is not running: what the inspected zones\' clients send past this firewall over IPv4 is dropped until it runs, as an intrusion prevention system that is down drops what is handed to it.') }}</span>
    <span id="hp-inspect-start" class="text-warning" style="display: none;">{{ lang._('os-xgs-npu is installed: Suricata sees only how a connection the coprocessor takes over starts - in the lab on an XGS 3300 its last alert came in a connection\'s first 10 seconds, on less than a tenth of its bytes. To inspect a zone whole, set a tag in Settings and name it in XGS: Settings, Never offloaded by a rule\'s tag; this plugin never changes XGS: Settings.') }}</span>
    <span id="hp-inspect-kept" style="display: none;"><span id="hp-inspect-kept-help" class="hidden" data-for="help_for_page"></span></span>
</div>

<div id="hp-held" class="alert alert-warning" role="alert" style="display: none; margin: 0 0 10px;"></div>
<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#policies">{{ lang._('Policies') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="policies" class="tab-pane active">
        <div class="hp-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_policies"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('Where the logged-in clients of each captive portal zone may go past this firewall, and how fast.') }}</span>
        </div>
        <div class="hidden text-muted hp-note" data-for="help_for_policies">
            {{ lang._('A policy decides where its zone\'s logged-in clients may go past this firewall before your own firewall rules do, and blocks the rest past it; what they reach on the firewall itself, and what they send to their own segment\'s multicast and broadcast addresses, stay as your rules make them. pf decides a connection when it opens: Apply cuts each connection a policy\'s rules made that it no longer allows - a destination taken off, a limit set, changed or taken off - and, in a zone whose policy changed, its clients\' connections past this firewall that its rules did not make; with os-xgs-npu, on the coprocessor first.') }}
        </div>
        <div class="hidden text-muted hp-note" data-for="help_for_policies">
            {{ lang._('Each limit is per client: pipes in Firewall: Shaper with this plugin\'s origin, a download and an upload pipe for IPv4 and for IPv6, each client\'s address a queue of its own. Each Apply reloads the filter, and os-xgs-npu then takes every connection out of the coprocessor; each goes back to it as it carries traffic.') }}
        </div>
        <div class="hidden text-muted hp-note" data-for="help_for_policies">
            {{ lang._('Inspection hands a zone\'s IPv4 traffic past this firewall to Suricata through its own rules, in Intrusion Detection\'s Divert (IPS) mode: each zone on its own, and Intrusion Detection\'s settings as you set them. IPv6 is not inspected: the plugin\'s rules do not hand it over yet, so it passes as without inspection. Intrusion Detection\'s own Apply does not load these rules again: after you turn it on or off or change its mode, Apply here. Suricata\'s alerts and blocks are on its own pages, Services: Intrusion Detection. Turning inspection on or off cuts the zone\'s connections at Apply, so each opens again under the new rules.') }}
        </div>
        <table id="grid-policies" class="table table-condensed table-hover table-striped" data-editDialog="DialogPolicy">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="boolean" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="zone" data-type="string">{{ lang._('Zone') }}</th>
                    <th data-column-id="destinations" data-type="string" data-formatter="destinations">{{ lang._('Allowed destinations') }}</th>
                    <th data-column-id="download" data-type="string" data-formatter="limit">{{ lang._('Download per client') }}</th>
                    <th data-column-id="upload" data-type="string" data-formatter="limit">{{ lang._('Upload per client') }}</th>
                    <th data-column-id="inspect" data-type="string" data-formatter="inspect" data-visible="false">{{ lang._('Inspection') }}</th>
                    <th data-column-id="description" data-type="string" data-visible="false">{{ lang._('Description') }}</th>
                    <th data-column-id="state" data-type="string" data-formatter="state" data-sortable="false">{{ lang._('State') }}</th>
                    <th data-column-id="commands" data-width="9em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-plus fa-fw"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-trash-o fa-fw"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
        <div id="hp-policies-empty" class="text-muted hp-note" style="display: none;"></div>
        <div class="hp-foot">
            <button id="applyPoliciesAct" class="btn btn-primary" type="button"><b>{{ lang._('Apply') }}</b> <i id="hp-policies-progress"></i></button>
            <div id="hp-policies-result" style="display: none; padding-top: 10px;"></div>
        </div>
    </div>
    <div id="settings" class="tab-pane">
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general', 'apply_btn_id': 'applyAct']) }}
        <div style="padding: 0 15px 15px;"><div id="hp-result" style="display: none;"></div></div>
    </div>
</div>

{{ partial("layout_partials/base_dialog", ['fields': formDialogPolicy, 'id': 'DialogPolicy', 'label': lang._('Edit policy')]) }}
{{ partial("OPNsense/HotspotPolicy/credit") }}
