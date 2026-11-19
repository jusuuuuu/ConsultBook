/**
 * ConsultBook - Registration Password Meter
 * Server-side validation remains authoritative.
 */

(() => {
    'use strict';

    const form = document.getElementById('regForm');
    const password = document.getElementById('password');
    const confirmation = document.getElementById('repassword');

    const bar = document.getElementById('strengthBar');
    const strengthLabel = document.getElementById('reg-strength-label');

    const passwordError = document.getElementById('reg-password-error');
    const confirmationError = document.getElementById('reg-repassword-error');

    if (
        !form ||
        !password ||
        !confirmation ||
        !bar ||
        !strengthLabel ||
        !passwordError ||
        !confirmationError
    ) {
        return;
    }

    const min = Number(password.minLength) || 8;
    const max = Number(password.maxLength) || 64;

    function strength(value) {

        let classes = 0;

        if (/[a-z]/.test(value)) classes++;
        if (/[A-Z]/.test(value)) classes++;
        if (/[0-9]/.test(value)) classes++;
        if (/[^A-Za-z0-9]/.test(value)) classes++;

        if (value.length < min || classes < 3) {
            return 'Weak';
        }

        if (value.length >= 12 && classes === 4) {
            return 'Strong';
        }

        return 'Medium';
    }

    function updateMeter() {

        const value = password.value;

        if (value.length === 0) {

            bar.style.width = '0%';
            bar.style.background = 'transparent';

            strengthLabel.textContent = 'Strength: —';

            return 'Weak';
        }

        const level = strength(value);

        bar.style.width =
            level === 'Strong' ? '100%' :
            level === 'Medium' ? '60%' : '25%';

        bar.style.background =
            level === 'Strong' ? '#277a4d' :
            level === 'Medium' ? '#b7791f' : '#c0392b';

        strengthLabel.textContent =
            'Strength: ' + level +
            ' — use at least three of lowercase, uppercase, numbers, and symbols.';

        return level;
    }

    function setError(field, element, message) {

        element.textContent = message;

        field.setAttribute(
            'aria-invalid',
            message ? 'true' : 'false'
        );
    }

    password.addEventListener('input', () => {

        setError(password, passwordError, '');

        updateMeter();

        if (
            confirmation.value &&
            password.value === confirmation.value
        ) {
            setError(confirmation, confirmationError, '');
        }
    });

    confirmation.addEventListener('input', () => {

        const message =
            confirmation.value &&
            confirmation.value !== password.value
                ? 'Passwords do not match.'
                : '';

        setError(
            confirmation,
            confirmationError,
            message
        );
    });

    form.addEventListener('submit', (event) => {

        const level = updateMeter();

        let pwdMessage = '';
        let confirmationMessage = '';

        if (!password.value) {

            pwdMessage = 'Password is required.';

        } else if (
            password.value.length < min ||
            password.value.length > max
        ) {

            pwdMessage =
                `Password must be between ${min} and ${max} characters.`;

        } else if (level === 'Weak') {

            pwdMessage =
                'Password is too weak. Include at least three of: ' +
                'lowercase letters, uppercase letters, numbers, and symbols.';
        }

        if (!confirmation.value) {

            confirmationMessage =
                'Please re-enter your password.';

        } else if (
            password.value !== confirmation.value
        ) {

            confirmationMessage =
                'Passwords do not match.';
        }

        setError(
            password,
            passwordError,
            pwdMessage
        );

        setError(
            confirmation,
            confirmationError,
            confirmationMessage
        );

        if (pwdMessage || confirmationMessage) {

            event.preventDefault();

            if (pwdMessage) {
                password.focus();
            } else {
                confirmation.focus();
            }
        }
    });

    updateMeter();

})();