/** ConsultBook monitoring dashboard: read-only JSON refresh, every 60 seconds. */
(() => {
    'use strict';
    const endpoint = 'php/admin_security_data.php';
    const $ = id => document.getElementById(id);
    const form = $('cb-monitor-filters');
    const status = $('cb-monitor-status');
    const countdown = $('cb-countdown');
    let seconds = 60;
    let inFlight = false;

    const cell = (text, className) => {
        const el = document.createElement('td');
        el.textContent = text == null || text === '' ? '—' : String(text);
        if (className) el.className = className;
        return el;
    };

    const makeRow = values => {
        const tr = document.createElement('tr');
        values.forEach(v => tr.appendChild(cell(v)));
        return tr;
    };

    function fillTable(id, rows, formatter, colSpan, emptyLabel) {
        const tbody = $(id);
        const elements = rows.length
            ? rows.map(formatter)
            : [(() => {
                const tr = document.createElement('tr');
                const td = cell(emptyLabel, 'cb-empty');
                td.colSpan = colSpan;
                tr.appendChild(td);
                return tr;
            })()];
        tbody.replaceChildren(...elements);
    }

    function renderChart(hours) {
        const chart = $('cb-hourly-chart');
        const max = Math.max(1, ...hours.map(h => Number(h.count) || 0));
        chart.setAttribute('aria-label', 'Failed login attempts for the last 24 hours. ' +
            hours.map(h => `${h.label}: ${h.count}`).join('; '));
        chart.replaceChildren(...hours.map((h, idx) => {
            const slot = document.createElement('div');
            slot.className = 'cb-hour-slot';
            slot.title = `${h.label}: ${h.count} failed logins`;
            const count = document.createElement('span');
            count.className = 'cb-hour-count';
            count.textContent = String(h.count);
            const bar = document.createElement('div');
            bar.className = 'cb-hour-bar';
            bar.style.height = `${Math.max(2, Math.round((Number(h.count) || 0) / max * 125))}px`;
            const label = document.createElement('span');
            label.className = 'cb-hour-label';
            label.textContent = idx % 3 === 0 ? h.short_label : '';
            slot.append(count, bar, label);
            return slot;
        }));
    }

    function render(data) {
        document.querySelectorAll('[data-stat]').forEach(el => {
            const key = el.getAttribute('data-stat');
            el.textContent = String(data.summary[key] ?? 0);
        });
        renderChart(data.hourly_failures || []);
        fillTable('cb-top-ips', data.top_ips || [], ip =>
            makeRow([ip.ip, ip.failures, ip.blocked ? 'BLOCKED' : 'Not blocked']),
            3, 'No failed login IPs in the last 24 hours.');
        fillTable('cb-security-flags', data.flags || [], flag =>
            makeRow([flag.pattern_name, flag.target,
                `${flag.details || ''} (${flag.created_at} PHT)`]),
            3, 'No monitoring flags yet.');
        fillTable('cb-recent-events', data.recent_events || [], event =>
            makeRow([event.created_at, event.event_type,
                event.username_typed, event.ip_address,
                event.user_agent, event.details]),
            6, 'No events match the selected filters.');
        status.textContent = `Last refreshed: ${data.generated_at}. Latest 50 matching events.`;
    }

    async function refresh() {
        if (inFlight) return;
        inFlight = true;
        try {
            const params = new URLSearchParams(new FormData(form));
            const response = await fetch(`${endpoint}?${params}`, {
                credentials: 'same-origin', cache: 'no-store',
                headers: { Accept: 'application/json' }
            });
            if (!response.ok) {
                throw new Error(response.status === 403
                    ? 'Access denied or session expired. Sign in as an administrator again.'
                    : `Server returned ${response.status}.`);
            }
            render(await response.json());
        } catch (error) {
            status.textContent = `Monitoring data unavailable: ${error.message}`;
        } finally {
            inFlight = false;
            seconds = 60;
            countdown.textContent = '60';
        }
    }

    form.addEventListener('submit', event => {
        event.preventDefault();
        refresh();
    });
    $('cb-reset-filters').addEventListener('click', () => {
        form.reset();
        refresh();
    });
    $('cb-refresh-now').addEventListener('click', refresh);
    window.setInterval(() => {
        seconds--;
        if (seconds <= 0) {
            refresh();
        } else {
            countdown.textContent = String(seconds);
        }
    }, 1000);
    refresh();
})();
