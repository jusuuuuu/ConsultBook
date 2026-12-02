(() => {
    'use strict';

    const form = document.getElementById('cb-change-password-form');
    const password = document.getElementById('cb-new-password');
    const confirmation = document.getElementById('cb-confirm-password');
    const fill = document.getElementById('cb-strength-fill');
    const label = document.getElementById('cb-strength-label');
    const passwordError = document.getElementById('cb-password-error');
    const confirmationError = document.getElementById('cb-repassword-error');

    if (!form || !password || !confirmation || !fill || !label) return;

    // Password visibility is presentation-only; strength and server validation
    // always use the same input values regardless of whether they are visible.
    form.querySelectorAll('[data-password-toggle]').forEach(button => {
        button.addEventListener('click', () => {
            const input = document.getElementById(button.dataset.passwordToggle);
            if (!input) return;
            const nowVisible = input.type === 'password';
            input.type = nowVisible ? 'text' : 'password';
            button.textContent = nowVisible ? 'Hide' : 'Show';
            button.setAttribute('aria-pressed', String(nowVisible));
            button.setAttribute('aria-label', (nowVisible ? 'Hide ' : 'Show ') +
                (input === confirmation ? 'confirmed password' : 'new password'));
        });
    });

    const min = Number(password.minLength) || 8;
    const max = Number(password.maxLength) || 64;

    function strength(value) {
        let classes = 0;
        if (/[a-z]/.test(value)) classes++;
        if (/[A-Z]/.test(value)) classes++;
        if (/[0-9]/.test(value)) classes++;
        if (/[^A-Za-z0-9]/.test(value)) classes++;
        if (value.length < min || value.length > max || classes < 3) return 'Weak';
        if (value.length >= 12 && classes === 4) return 'Strong';
        return 'Medium';
    }

    function update() {
        const value = password.value;
        const level = strength(value);
        fill.dataset.level = level.toLowerCase();
        label.textContent = 'Strength: ' + level +
            (level === 'Strong'
                ? ' — Password meets the requirement.'
                : ' — Strong required: 12–64 characters with uppercase, lowercase, a number and a symbol.');
        return level;
    }

    password.addEventListener('input', () => {
        passwordError.textContent = '';
        update();
    });

    confirmation.addEventListener('input', () => {
        confirmationError.textContent = '';
    });

    form.addEventListener('submit', event => {
        const level = update();
        passwordError.textContent = '';
        confirmationError.textContent = '';

        if (level !== 'Strong') {
            event.preventDefault();
            passwordError.textContent = 'A Strong password is required.';
            password.focus();
        } else if (password.value !== confirmation.value) {
            event.preventDefault();
            confirmationError.textContent = 'Mismatch Password.';
            confirmation.focus();
        }
    });
    update();
})();
