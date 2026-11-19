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

    function strength(value) {
        let classes = 0;
        if (/[a-z]/.test(value)) classes++;
        if (/[A-Z]/.test(value)) classes++;
        if (/[0-9]/.test(value)) classes++;
        if (/[^A-Za-z0-9]/.test(value)) classes++;
        if (value.length < 8 || classes < 3) return 'Weak';
        if (value.length >= 12 && classes === 4) return 'Strong';
        return 'Medium';
    }

    function update() {
        const value = password.value;
        const level = strength(value);
        fill.dataset.level = level.toLowerCase();
        label.textContent = 'Strength: ' + level +
            ' — use at least three character types (lowercase, uppercase, numbers, symbols).';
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

        if (level === 'Weak') {
            event.preventDefault();
            passwordError.textContent = 'Password is too weak. Use at least three character types.';
            password.focus();
        } else if (password.value !== confirmation.value) {
            event.preventDefault();
            confirmationError.textContent = 'Mismatch Password.';
            confirmation.focus();
        }
    });
    update();
})();
