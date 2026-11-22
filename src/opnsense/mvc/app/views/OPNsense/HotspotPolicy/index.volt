{#
 # SPDX-License-Identifier: BSD-2-Clause
 # Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 #
 # Services: Captive Portal: Zone Policy (XGS: Hotspot Policy when os-xgs-npu is installed) - one policy for
 # each captive portal zone: where its logged-in clients may go past this firewall and how fast each of them
 # may download and upload, what of it is in force, and the settings.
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

        /* the last status read, and each policy's entry of it by its uuid */
        let status = null;
        let entries = {};

        const states = {
            'in_force': "{{ lang._('in force') }}",
            'plugin_off': "{{ lang._('off') }}",
            'off': "{{ lang._('off') }}",
            'zone_missing': "{{ lang._('its zone is no longer there') }}",
            'zone_off': "{{ lang._('its zone is off') }}",
            'zone_no_rules': "{{ lang._('nothing registered: its zone has Disable firewall rules set') }}",
            'zone_taken': "{{ lang._('another policy has its zone') }}",
            'empty': "{{ lang._('none of its destinations can be named: its clients reach nothing past this firewall') }}"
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
         * Settings names the tag that keeps those connections with the host.
         */
        function draw(data) {
            status = data;
            entries = {};
            $.each((data && data.policies) || [], function (i, p) {
                entries[p.uuid] = p;
            });
            const $cards = $('#hp-cards').empty();
            if (!data || !data.counts) {
                $cards.append(card('bad', 'fa-wifi', "{{ lang._('Hotspot Policy') }}", "{{ lang._('Status could not be read.') }}",
                    data && data.errors ? data.errors.join(' ') : ''));
                $.each(['hp-off', 'hp-alone', 'hp-kept', 'hp-untagged', 'hp-notag', 'hp-upload', 'hp-pending', 'hp-byhand',
                    'hp-orphans', 'hp-pf'], function (i, id) {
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

            $('#hp-off').toggle(!on);
            $('#hp-alone').toggle(on && !xgs.installed);
            $('#hp-kept').toggle(on && !!xgs.installed && !!xgs.named && c.limits > 0).text(plain(
                "{{ lang._('os-xgs-npu is installed: the connections of a zone with a limit carry the tag %s, which XGS: Settings names in Never offloaded by a rule\'s tag, so they stay with the host, where pf\'s pipes see them. In the lab on an XGS 3300 a download through a 20 Mbit/s limit kept to 19.4 Mbit/s; uploads are not measured yet.') }}"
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
        }

        function refresh() {
            ajaxGet('/api/hotspotpolicy/service/status', {}, function (data) {
                draw(data);
                $('#grid-policies').bootgrid('reload');
            });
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
            options: {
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
            }
        });

        $('#refreshAct').click(function () {
            refresh();
        });

        /* what Apply did, a line a change, under the button it was asked from */
        function said($result, data) {
            const lines = (data && data.changes ? data.changes : []).concat(data && data.notes ? data.notes : [])
                .concat(data && data.warnings ? data.warnings : []).concat(data && data.errors ? data.errors : []);
            const cut = data && data.cut && data.cut.status === 'ok' ? data.cut.cut : null;
            if (cut) {
                lines.push(count(cut) + ' ' + "{{ lang._('connections cut') }}");
            }
            $result.attr('class', data && data.status === 'ok' ? 'text-muted' : 'alert alert-danger')
                .text(plain(lines.length ? lines.join(' · ') : "{{ lang._('Nothing to change.') }}")).show();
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
    <span id="hp-alone" style="display: none;">{{ lang._('Without os-xgs-npu pf alone carries the traffic: every connection its zone\'s rules let through goes through its pipes; not measured with this plugin yet.') }}</span>
    <span id="hp-kept" style="display: none;"></span>
    <span id="hp-untagged" class="text-danger" style="display: none;"></span>
    <span id="hp-notag" class="text-danger" style="display: none;">{{ lang._('No tag is set in Settings: on the coprocessor a limited connection leaves its limit behind.') }}</span>
    <span id="hp-upload" class="text-warning" style="display: none;">{{ lang._('Upload limits are not measured yet through an XGS appliance\'s ports: an upload through such a limit stopped after its first second while the limit acted where the upload comes in; it now acts on the upload\'s way out of this firewall.') }}</span>
    <span id="hp-pending" class="text-warning" style="display: none;">{{ lang._('Changes are saved that are not applied yet: Apply puts them in force.') }}</span>
    <span id="hp-byhand" class="text-warning" style="display: none;">{{ lang._('Pipes changed by hand in Firewall: Shaper are kept as they are and named in their policy\'s row, until its command takes them back.') }}</span>
    <span id="hp-orphans" class="text-warning" style="display: none;">{{ lang._('Pipes of this plugin\'s that no policy needs any more are in Firewall: Shaper: Apply takes them out.') }}</span>
    <span id="hp-pf" class="text-warning" style="display: none;">{{ lang._('pf\'s rules could not be read: whether each policy is in force is not known.') }}</span>
</div>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#policies">{{ lang._('Policies') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="policies" class="tab-pane active">
        <table id="grid-policies" class="table table-condensed table-hover table-striped" data-editDialog="DialogPolicy">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="boolean" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="zone" data-type="string">{{ lang._('Zone') }}</th>
                    <th data-column-id="destinations" data-type="string" data-formatter="destinations">{{ lang._('Allowed destinations') }}</th>
                    <th data-column-id="download" data-type="string" data-formatter="limit">{{ lang._('Download per client') }}</th>
                    <th data-column-id="upload" data-type="string" data-formatter="limit">{{ lang._('Upload per client') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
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
        <div class="text-muted hp-note">
            {{ lang._('A policy decides where its zone\'s logged-in clients may go past this firewall before your own firewall rules do, and blocks the rest past it; what they reach on the firewall itself, and what they send to their own segment\'s multicast and broadcast addresses, stay as your rules make them. pf decides a connection when it opens: Apply cuts each connection a policy\'s rules made that it no longer allows - a destination taken off, a limit set, changed or taken off - and, in a zone whose policy changed, its clients\' connections past this firewall that its rules did not make; with os-xgs-npu, on the coprocessor first.') }}
        </div>
        <div class="text-muted hp-note">
            {{ lang._('Each limit is per client: pipes in Firewall: Shaper with this plugin\'s origin, a download and an upload pipe for IPv4 and for IPv6, each client\'s address a queue of its own. Each Apply reloads the filter, and os-xgs-npu then takes every connection out of the coprocessor; each goes back to it as it carries traffic.') }}
        </div>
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
