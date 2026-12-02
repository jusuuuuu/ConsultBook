/**
 * ConsultBook - Registration Password Meter and immediate feedback.
 * Server-side validation remains authoritative.
 */
(() => {
    'use strict';

    const form = document.getElementById('regForm');
    const password = document.getElementById('password');
    const confirmation = document.getElementById('repassword');
    const bar = document.getElementById('strengthBar');
    const strengthLabel = document.getElementById('reg-strength-label');
    const confirmationError = document.getElementById('reg-repassword-error');

    if (!form || !password || !confirmation || !bar || !strengthLabel ||
        !confirmationError) return;

    form.querySelectorAll('[data-password-toggle]').forEach(button => {
        button.addEventListener('click', () => {
            const target = document.getElementById(button.dataset.passwordToggle);
            if (!target) return;
            const visible = target.type === 'password';
            target.type = visible ? 'text' : 'password';
            button.textContent = visible ? 'Hide' : 'Show';
            button.setAttribute('aria-pressed', String(visible));
            button.setAttribute('aria-label', (visible ? 'Hide ' : 'Show ') +
                (target.id === 'repassword' ? 'confirmed password' : 'password'));
        });
    });

    const min = Number(password.minLength) || 8;
    const max = Number(password.maxLength) || 64;

    function strength(value) {
        const groups = [
            /[a-z]/.test(value),
            /[A-Z]/.test(value),
            /[0-9]/.test(value),
            /[^A-Za-z0-9]/.test(value)
        ].filter(Boolean).length;

        if (value.length < min || groups < 3) return 'Weak';
        return value.length >= 12 && groups === 4 ? 'Strong' : 'Medium';
    }

    function updateMeter() {
        if (!password.value) {
            bar.style.width = '0%';
            bar.style.background = 'transparent';
            strengthLabel.textContent = 'Strength: — · Use 12+ characters with uppercase, lowercase, numbers and symbols.';
            return;
        }

        const level = strength(password.value);
        bar.style.width = level === 'Strong' ? '100%' :
            level === 'Medium' ? '60%' : '25%';
        bar.style.background = level === 'Strong' ? '#277a4d' :
            level === 'Medium' ? '#b7791f' : '#c0392b';
        const lengthHint = level === 'Strong'
            ? 'This password meets the registration requirement.'
            : 'Strong required: at least 12 characters, uppercase, lowercase, a number and a symbol.';
        strengthLabel.textContent = 'Strength: ' + level + ' — ' + lengthHint;
    }

    function setError(field, errorElement, message) {
        errorElement.textContent = message;
        field.setAttribute('aria-invalid', message ? 'true' : 'false');
    }

    function passwordMessage() {
        if (!password.value) return 'Password is required.';
        if (password.value.length < min || password.value.length > max) {
            return `Password must be between ${min} and ${max} characters.`;
        }
        if (strength(password.value) !== 'Strong') {
            return 'A Strong password is required: at least 12 characters, uppercase, lowercase, numbers and symbols.';
        }
        return '';
    }

    function confirmationMessage() {
        if (!confirmation.value) return 'Please re-enter your password.';
        return confirmation.value === password.value ? '' : 'Passwords do not match.';
    }

    password.addEventListener('input', () => {
        updateMeter();
        password.setAttribute('aria-invalid', passwordMessage() ? 'true' : 'false');
        // Also recheck confirmation if the original password changes.
        if (confirmation.value) {
            setError(confirmation, confirmationError, confirmationMessage());
        }
    });

    confirmation.addEventListener('input', () => {
        setError(confirmation, confirmationError, confirmationMessage());
    });

    form.addEventListener('submit', event => {
        // The page wizard validates credentials on its own step. Avoid
        // moving focus to a hidden password field on earlier steps.
        if (form.classList.contains('cb-wizard-enabled')) return;
        updateMeter();
        const pwdMessage = passwordMessage();
        const confirmMessage = confirmationMessage();
        password.setAttribute('aria-invalid', pwdMessage ? 'true' : 'false');
        setError(confirmation, confirmationError, confirmMessage);

        if (pwdMessage || confirmMessage) {
            event.preventDefault();
            (pwdMessage ? password : confirmation).focus();
        }
    });

    if (strengthLabel.dataset.serverError) {
        strengthLabel.textContent = strengthLabel.dataset.serverError;
    } else {
        updateMeter();
    }
})();
