/**
 * ConsultBook - Login Page JavaScript
 *
 * Handles:
 * - Password visibility
 * - CAPTCHA refresh
 * - Account lockout countdown
 *
 * PHP remains responsible for all authentication,
 * CAPTCHA validation, and security enforcement.
 */

document.addEventListener('DOMContentLoaded', function () {

    // ==========================================
    // 1. Show / Hide Password
    // ==========================================

    const toggle = document.getElementById('togglePass');
    const password = document.getElementById('password');

    if (toggle && password) {

        toggle.addEventListener('click', function () {

            const show = password.type === 'password';

            password.type = show ? 'text' : 'password';

            toggle.textContent = show ? 'Hide' : 'Show';
        });
    }

    // ==========================================
    // 2. Refresh CAPTCHA
    // ==========================================

    const captchaImage = document.getElementById(
        'loginCaptcha'
    );

    if (captchaImage) {

        const refreshCaptcha = function () {
            captchaImage.src =
                'captcha.php?refresh=' + Math.random();
        };

        captchaImage.addEventListener(
            'click',
            refreshCaptcha
        );

        captchaImage.addEventListener(
            'keydown',
            function (event) {

                if (
                    event.key === 'Enter' ||
                    event.key === ' '
                ) {
                    event.preventDefault();
                    refreshCaptcha();
                }
            }
        );
    }

    // ==========================================
    // 3. Account Lockout Countdown
    // ==========================================

    const countdown = document.getElementById('countdown');

    if (!countdown) {
        return;
    }

    const loginButton = document.getElementById('loginBtn');

    if (loginButton) {
        loginButton.disabled = true;

        loginButton.classList.add(
            'cb-login-button-locked'
        );
    }

    // Disable registration during lockout,
    // but keep Forgot Password accessible.

    const registerLink = document.querySelector(
        '.cb-login-register'
    );

    if (registerLink) {

        registerLink.classList.add(
            'cb-login-link-locked'
        );

        registerLink.setAttribute(
            'aria-disabled',
            'true'
        );

        registerLink.removeAttribute('href');
        registerLink.tabIndex = -1;
    }

    let timeLeft = parseInt(
        countdown.dataset.time,
        10
    );

    if (!Number.isFinite(timeLeft)) {
        return;
    }

    if (timeLeft <= 0) {
        window.location.reload();
        return;
    }

    const timer = window.setInterval(function () {

        timeLeft -= 1;

        countdown.textContent = String(
            Math.max(0, timeLeft)
        );

        if (timeLeft <= 0) {

            window.clearInterval(timer);

            window.location.reload();
        }

    }, 1000);

});
