/**
 * ConsultBook - Registration OTP Resend Countdown
 *
 * This script only controls the visible countdown.
 * PHP continues to enforce OTP security restrictions.
 */

document.addEventListener('DOMContentLoaded', function () {
    'use strict';

    const button = document.getElementById('resendBtn');

    if (!button) {
        return;
    }

    const raw = Number(button.dataset.cooldown);

    const seconds = Number.isFinite(raw)
        ? Math.max(0, Math.ceil(raw))
        : 0;

    if (seconds === 0) {
        return;
    }

    button.disabled = true;

    const endsAt = Date.now() + seconds * 1000;

    function updateCountdown() {
        const remaining = Math.max(
            0,
            Math.ceil((endsAt - Date.now()) / 1000)
        );

        if (remaining === 0) {
            button.disabled = false;
            button.textContent = 'Resend OTP';
            window.clearInterval(timer);
        } else {
            button.textContent = `Resend in ${remaining}s`;
        }
    }

    const timer = window.setInterval(
        updateCountdown,
        250
    );

    updateCountdown();
});
