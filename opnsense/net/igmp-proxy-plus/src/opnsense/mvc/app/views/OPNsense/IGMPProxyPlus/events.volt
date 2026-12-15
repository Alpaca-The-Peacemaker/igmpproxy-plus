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

        let all = [];

        function updateIfFilter() {
            const cur = $('#ev-iface').val() || '';
            const ifs = {};
            all.forEach(function (e) {
                if (e['if']) {
                    ifs[e['if']] = true;
                }
            });
            let opts = '<option value="">{{ lang._('All interfaces') }}</option>';
            Object.keys(ifs).sort().forEach(function (n) {
                opts += '<option value="' + esc(n) + '"' + (n === cur ? ' selected' : '') + '>' + esc(n) + '</option>';
            });
            $('#ev-iface').html(opts);
        }

        function draw() {
            const f = ($('#ev-filter').val() || '').toLowerCase();
            const iface = $('#ev-iface').val() || '';
            const routine = $('#ev-routine').is(':checked');
            let rows = '';
            all.forEach(function (e) {
                if (!routine && (e.ev === 'report' || e.ev === 'query')) {
                    return;
                }
                if (iface && e['if'] && e['if'] !== iface) {
                    return;
                }
                const rest = {};
                Object.keys(e).forEach(function (k) {
                    if (['ts', 'ev', 'group', 'if', 'host'].indexOf(k) < 0) {
                        rest[k] = e[k];
                    }
                });
                const details = Object.keys(rest).length ? JSON.stringify(rest) : '';
                const line = [e.ts, e.ev, e.group, e['if'], e.host, details].join(' ').toLowerCase();
                if (f && line.indexOf(f) < 0) {
                    return;
                }
                const d = new Date(e.ts);
                const ts = isNaN(d.getTime()) ? (e.ts || '') : d.toLocaleString();
                rows += '<tr><td>' + esc(ts) + '</td><td><b>' + esc(e.ev) + '</b></td><td>' +
                    esc(e.group || '') + '</td><td>' + esc(e['if'] || '') + '</td><td>' + esc(e.host || '') +
                    '</td><td><small>' + esc(details) + '</small></td></tr>';
            });
            $('#tbl-events tbody').html(rows || '<tr><td colspan="6"><em>{{ lang._('No events') }}</em></td></tr>');
        }

        function refresh() {
            ajaxGet('/api/igmpproxyplus/service/events', {}, function (data) {
                all = (data && data.events) || [];
                updateIfFilter();
                draw();
            });
        }

        $('#ev-download').on('click', function () {
            const lines = all.slice().reverse().map(function (e) { return JSON.stringify(e); }).join('\n') + (all.length ? '\n' : '');
            const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 16);
            const url = URL.createObjectURL(new Blob([lines], {type: 'application/x-ndjson'}));
            const a = document.createElement('a');
            a.href = url;
            a.download = 'igmpproxy-plus-events-' + stamp + '.jsonl';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        });

        $('#ev-filter').on('input', draw);
        $('#ev-iface').on('change', draw);
        $('#ev-routine').on('change', draw);
        $('#ev-refresh').on('click', refresh);
        refresh();
        updateServiceControlUI('igmpproxyplus');
    });
</script>

<div class="content-box">
    <div style="padding: 10px;">
        <p>{{ lang._('The last 1000 joins, leaves, stream starts and stops, timeouts and queries, newest first. The complete log is the JSON Lines file /var/log/igmpproxy-plus-events.jsonl.') }}</p>
        <div class="form-inline" style="margin-bottom: 10px;">
            <input id="ev-filter" type="text" class="form-control" placeholder="{{ lang._('Filter: device, group, event...') }}"/>
            <select id="ev-iface" class="form-control" style="margin-left: 6px;"></select>
            <label style="margin: 0 10px;"><input id="ev-routine" type="checkbox"/> {{ lang._('Show routine reports and queries') }}</label>
            <button id="ev-refresh" class="btn btn-default">{{ lang._('Reload') }}</button>
            <button id="ev-download" class="btn btn-primary" style="margin-left: 6px;">{{ lang._('Download log') }}</button>
        </div>
        <table id="tbl-events" class="table table-condensed table-striped">
            <thead>
            <tr>
                <th>{{ lang._('Time') }}</th>
                <th>{{ lang._('Event') }}</th>
                <th>{{ lang._('Group') }}</th>
                <th>{{ lang._('Interface') }}</th>
                <th>{{ lang._('Device') }}</th>
                <th>{{ lang._('Details') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
        </table>
    </div>
</div>
