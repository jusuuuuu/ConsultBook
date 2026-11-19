/**
 * ConsultBook - OTP Resend Countdown
 *
 * Controls the visual countdown of the
 * Resend OTP button.
 *
 * PHP continues to enforce OTP expiration,
 * attempts, cooldowns, and resend limits.
 */

(() => {
    'use strict';

    const button = document.getElementById('resendBtn');

    if (!button) {
        return;
    }

    let remaining = Math.max(
        0,
        Number(button.dataset.cooldown) || 0
    );

    if (remaining <= 0) {
        return;
    }

    const timer = window.setInterval(() => {

        remaining -= 1;

        if (remaining <= 0) {

            window.clearInterval(timer);

            button.disabled = false;
            button.textContent = 'Resend OTP';

        } else {

            button.textContent = `Resend in ${remaining}s`;

        }

    }, 1000);
})();
