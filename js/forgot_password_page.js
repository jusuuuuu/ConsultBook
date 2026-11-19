/**
 * ConsultBook — Forgot Password CAPTCHA refresh.
 * Client-side presentation only; PHP performs all verification.
 */
document.addEventListener('DOMContentLoaded', function () {
    'use strict';

    const image = document.getElementById('cb-recovery-captcha-image');
    if (!image) return; // Step 2 shows security questions, not a CAPTCHA.

    function refreshCaptcha() {
        image.src = 'captcha.php?refresh=' + Date.now();
    }

    image.addEventListener('click', refreshCaptcha);
    image.addEventListener('keydown', function (event) {
        if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            refreshCaptcha();
        }
    });
});
