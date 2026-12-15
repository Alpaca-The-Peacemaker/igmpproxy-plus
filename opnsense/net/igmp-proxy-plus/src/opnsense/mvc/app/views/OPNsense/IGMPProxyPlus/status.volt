{#
 # Copyright (C) 2026 Alpaca_The_Peacemaker
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright
 #    notice, this list of conditions and the following disclaimer in the
 #    documentation and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<script>
    $(document).ready(function () {
        function esc(s) {
            return String(s == null ? '' : s)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function ms(v) {
            if (v == null || v < 0) {
                return '-';
            }
            if (v < 10000) {
                return (v / 1000).toFixed(1) + ' s';
            }
            let s = Math.round(v / 1000), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
            s = s % 60;
            return (h ? h + 'h ' : '') + (h || m ? m + 'm ' : '') + s + 's';
        }

        // Bit rate per stream keyed on daemon uptime_ms (no HTTP jitter, no stale departed groups)
        let last = {};
        function computeRates(st) {
            const now = (typeof st.uptime_ms === 'number') ? st.uptime_ms : Date.now();
            const out = {}, next = {};
            (st.groups || []).forEach(function (g) {
                if (g.bytes == null) {
                    return;
                }
                next[g.group] = {bytes: g.bytes, t: now};
                const p = last[g.group];
                if (p && g.bytes >= p.bytes && now > p.t) {
                    const bps = (g.bytes - p.bytes) * 8000 / (now - p.t);
                    out[g.group] = bps < 1e6 ? Math.round(bps / 1e3) + ' kbit/s' : (bps / 1e6).toFixed(1) + ' Mbit/s';
                }
            });
            last = next;
            return out;
        }

        function render(st) {
            if (st.error) {
                $('#status-error').text(st.error + (st.log && st.log.length ? ' (' + st.log.join(' | ') + ')' : '')).show();
                $('#status-body').hide();
                return;
            }
            $('#status-error').hide();
            $('#status-body').show();

            const alerts = [];
            if (st.upstream_join_failures > 0) {
                alerts.push('{{ lang._('Upstream joins refused by the kernel:') }} ' + Number(st.upstream_join_failures));
            }
            if (st.group_limit_refused > 0) {
                alerts.push('{{ lang._('Reports refused by group limit:') }} ' + Number(st.group_limit_refused));
            }
            if (st.device_limit_refused > 0) {
                alerts.push('{{ lang._('Reports refused by per-device limit:') }} ' + Number(st.device_limit_refused));
            }
            if (alerts.length) {
                $('#status-alerts').text(alerts.join(' · ')).show();
            } else {
                $('#status-alerts').hide();
            }

            const rates = computeRates(st);
            const c = st.config;
            $('#cfg-fastleave').text(c.fastleave);
            $('#cfg-lmq').text(c.last_member_query_count + ' x ' + c.last_member_query_interval_ms + ' ms');
            $('#cfg-uld').text(c.upstream_leave_delay_ms + ' ms');
            $('#cfg-qi').text(ms(c.query_interval_ms));
            $('#cfg-rob').text(c.robustness);
            $('#cfg-uptime').text(ms(st.uptime_ms));

            let rows = '', qRows = '';
            (st.interfaces || []).forEach(function (i) {
                const ds = i.state === 'downstream' || i.state === 'querier';
                rows += '<tr><td>' + esc(i.name) + '</td><td>' + esc(i.address) + '</td><td>' + esc(i.state) + '</td><td>' +
                    (ds ? esc(i.fastleave) : '-') + '</td><td>' +
                    (ds ? Number(i.last_member_query_count) + ' x ' + Number(i.last_member_query_interval_ms) + ' ms' : '-') + '</td><td>' +
                    (ds ? ms(i.group_membership_interval_ms) : '-') + '</td><td>' +
                    (i.querier ? (i.querier === 'self' ? '{{ lang._('this firewall') }}' : esc(i.querier)) : '-') + '</td></tr>';

                if (i.state === 'querier' && i.groups && i.groups.length) {
                    i.groups.forEach(function (qg) {
                        qRows += '<tr><td>' + esc(i.name) + '</td><td><b>' + esc(qg.group) + '</b></td><td>' +
                            esc(qg.last_reporter) + '</td><td>' +
                            (qg.checking ? '{{ lang._('checking after leave') }}' : '{{ lang._('expires in') }} ' + ms(qg.expires_in_ms)) +
                            '</td></tr>';
                    });
                }
            });
            $('#tbl-interfaces tbody').html(rows || '<tr><td colspan="7"><em>{{ lang._('No interfaces') }}</em></td></tr>');

            if (qRows) {
                $('#tbl-querier tbody').html(qRows);
                $('#querier-section').show();
            } else {
                $('#querier-section').hide();
            }

            rows = '';
            (st.groups || []).forEach(function (g) {
                let members = '';
                (g.members || []).forEach(function (m) {
                    let state = m.forwarding
                        ? (m.last_member_queries_left > 0 ? '{{ lang._('checking') }} (' + Number(m.last_member_queries_left) + ')' : '{{ lang._('forwarding') }}')
                        : '{{ lang._('stopped, querying') }}';
                    let hosts = (m.hosts || []).map(function (h) {
                        return esc(h.address) + ' <small class="text-muted">(' + ms(h.expires_in_ms) + ')</small>';
                    }).join(', ');
                    if (m.hosts_untracked) {
                        hosts += (hosts ? ', ' : '') + '{{ lang._('more, untracked') }}';
                    }
                    members += '<div><b>' + esc(m.interface) + '</b> ' + state + ' &ndash; {{ lang._('expires') }} ' +
                        ms(m.expires_in_ms) + (m.compat === 'v2' ? ' &ndash; {{ lang._('IGMPv2 host present') }}' : '') +
                        (hosts ? '<br/><small>' + hosts + '</small>' : '') + '</div>';
                });
                let up = g.upstream === 'joined'
                    ? (g.leave_in_ms >= 0 ? '{{ lang._('leaving in') }} ' + ms(g.leave_in_ms) : '{{ lang._('joined') }}')
                    : '{{ lang._('not joined') }}';
                if (g.stalled_ms >= 0) {
                    up += ' <span class="text-danger">{{ lang._('no data from the provider for') }} ' + ms(g.stalled_ms) + '</span>';
                }
                rows += '<tr><td><b>' + esc(g.group) + '</b></td><td>' + esc((g.sources || []).join(', ') || '-') + '</td><td>' + up +
                    '</td><td>' + (members || '<em>{{ lang._('no listeners') }}</em>') + '</td><td>' +
                    (rates[g.group] || '-') + '</td><td>' + (g.start_delay_ms >= 0 ? ms(g.start_delay_ms) : '-') + '</td><td>' +
                    Number(g.reports) + ' / ' + Number(g.leaves) + '</td><td>' + ms(g.age_ms) + '</td></tr>';
            });
            $('#tbl-groups tbody').html(rows || '<tr><td colspan="8"><em>{{ lang._('No active groups') }}</em></td></tr>');
        }

        let busy = false;
        function refresh() {
            if (busy) {
                return;
            }
            busy = true;
            ajaxGet('/api/igmpproxyplus/service/groups', {}, function (data) {
                busy = false;
                render(data || {error: 'no data'});
            });
        }

        $('#btn-refresh').on('click', function () {
            ajaxCall('/api/igmpproxyplus/service/refresh', {}, function (data) {
                $('#refresh-note').text(data && data.ok
                    ? '{{ lang._('Asked all devices; answers arrive within the query response interval.') }}'
                    : '{{ lang._('Could not send the query.') }}');
            });
        });

        refresh();
        setInterval(refresh, 2000);
        updateServiceControlUI('igmpproxyplus');
    });
</script>

<div class="content-box">
    <div id="status-error" class="alert alert-warning" style="display:none; margin:10px;"></div>
    <div id="status-alerts" class="alert alert-danger" style="display:none; margin:10px;"></div>
    <div id="status-body" style="padding: 10px;">
        <p>
            <button id="btn-refresh" class="btn btn-primary btn-xs">{{ lang._('Refresh groups') }}</button>
            <span id="refresh-note" class="text-muted"></span>
        </p>
        <h3>{{ lang._('Settings in use') }}</h3>
        <table class="table table-condensed">
            <thead>
            <tr>
                <th>{{ lang._('Fast leave') }}</th>
                <th>{{ lang._('Last member queries') }}</th>
                <th>{{ lang._('Upstream leave delay') }}</th>
                <th>{{ lang._('Query interval') }}</th>
                <th>{{ lang._('Robustness') }}</th>
                <th>{{ lang._('Uptime') }}</th>
            </tr>
            </thead>
            <tbody>
            <tr>
                <td id="cfg-fastleave"></td>
                <td id="cfg-lmq"></td>
                <td id="cfg-uld"></td>
                <td id="cfg-qi"></td>
                <td id="cfg-rob"></td>
                <td id="cfg-uptime"></td>
            </tr>
            </tbody>
        </table>

        <h3>{{ lang._('Interfaces') }}</h3>
        <table id="tbl-interfaces" class="table table-condensed table-striped">
            <thead>
            <tr>
                <th>{{ lang._('Interface') }}</th>
                <th>{{ lang._('Address') }}</th>
                <th>{{ lang._('Role') }}</th>
                <th>{{ lang._('Fast leave') }}</th>
                <th>{{ lang._('Last member queries') }}</th>
                <th>{{ lang._('Membership timeout') }}</th>
                <th>{{ lang._('Querier') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
        </table>

        <h3>{{ lang._('Multicast groups') }}</h3>
        <table id="tbl-groups" class="table table-condensed table-striped">
            <thead>
            <tr>
                <th>{{ lang._('Group') }}</th>
                <th>{{ lang._('Sources') }}</th>
                <th>{{ lang._('Upstream') }}</th>
                <th>{{ lang._('Downstream members') }}</th>
                <th>{{ lang._('Bit rate') }}</th>
                <th>{{ lang._('Started in') }}</th>
                <th>{{ lang._('Reports / leaves') }}</th>
                <th>{{ lang._('Age') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
        </table>

        <div id="querier-section" style="display:none;">
            <h3>{{ lang._('Querier-only memberships') }}</h3>
            <table id="tbl-querier" class="table table-condensed table-striped">
                <thead>
                <tr>
                    <th>{{ lang._('Interface') }}</th>
                    <th>{{ lang._('Group') }}</th>
                    <th>{{ lang._('Last reporter') }}</th>
                    <th>{{ lang._('State') }}</th>
                </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
</div>
