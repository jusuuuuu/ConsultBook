/**
 * ConsultBook — My Bookings / My Schedule status filters.
 * Read-only UI behavior. Booking actions, authorization and CSRF stay in PHP.
 */
(() => {
    'use strict';

    document.addEventListener('DOMContentLoaded', () => {
        const groups = [
            ['all', 'All'],
            ['upcoming', 'Upcoming'],
            ['completed', 'Completed'],
            ['cancelled', 'Cancelled']
        ];

        document.querySelectorAll('[data-cb-filter-tabs]').forEach(tabs => {
            const table = document.getElementById(tabs.dataset.cbTarget || '');
            if (!table || !table.tBodies.length) return;

            const body = table.tBodies[0];
            const rows = [...body.querySelectorAll('tr[data-cb-status]')];
            const builtInEmpty = [...body.rows].filter(row => !row.hasAttribute('data-cb-status'));
            const buttons = [...tabs.querySelectorAll('button[data-cb-filter]')];

            // All displayed times in ConsultBook refer to Philippine local time.
            function groupFor(row) {
                const status = (row.dataset.cbStatus || '').trim().toLowerCase();
                if (status === 'completed' || status === 'cancelled') return status;
                if (status === 'confirmed') {
                    const start = (row.dataset.cbStart || '').trim();
                    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/.test(start)) {
                        const timestamp = Date.parse(start + '+08:00');
                        if (Number.isFinite(timestamp) && timestamp > Date.now()) {
                            return 'upcoming';
                        }
                    }
                    // Past-but-unresolved confirmed bookings stay in All.
                    return 'past';
                }
                return 'other';
            }

            // Provide a filtered empty state without changing PHP's original
            // no-bookings message or rebuilding any booking/action elements.
            const emptyRow = document.createElement('tr');
            emptyRow.className = 'cb-filter-empty-row';
            emptyRow.hidden = true;
            const emptyCell = document.createElement('td');
            emptyCell.colSpan = table.tHead?.rows[0]?.cells.length || 6;
            emptyCell.className = 'cb-filter-empty-message';
            emptyRow.appendChild(emptyCell);
            body.appendChild(emptyRow);

            function render(filter) {
                const tally = { all: rows.length, upcoming: 0, completed: 0, cancelled: 0 };
                const classified = rows.map(row => ({row, group: groupFor(row)}));
                classified.forEach(item => {
                    if (Object.hasOwn(tally, item.group)) tally[item.group] += 1;
                });

                let visible = 0;
                classified.forEach(({row, group}) => {
                    const show = filter === 'all' || filter === group;
                    row.hidden = !show;
                    if (show) visible += 1;
                });

                builtInEmpty.forEach(row => {
                    row.hidden = filter !== 'all';
                });

                const description = groups.find(entry => entry[0] === filter)?.[1] || 'matching';
                emptyCell.textContent = `No ${description === 'All' ? '' : description.toLowerCase() + ' '}consultations found.`;
                emptyRow.hidden = visible > 0 || (filter === 'all' && builtInEmpty.length > 0);

                buttons.forEach(button => {
                    const type = button.dataset.cbFilter;
                    button.setAttribute('aria-pressed', type === filter ? 'true' : 'false');
                    const count = button.querySelector('[data-cb-count]');
                    if (count) count.textContent = String(tally[type] ?? 0);
                });
            }

            buttons.forEach(button => button.addEventListener('click', () => {
                render(button.dataset.cbFilter || 'all');
            }));

            // Progressive enhancement: without JavaScript the entire PHP table
            // remains visible, and no nonworking filter controls are shown.
            tabs.hidden = false;
            render('all');
        });
    });
})();
