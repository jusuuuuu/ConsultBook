(() => {
    'use strict';
    const form = document.getElementById('accountPasswordForm');
    if (!form) return;
    form.querySelectorAll('[data-password-toggle]').forEach(button => {
        button.addEventListener('click', () => {
            const target = document.getElementById(button.dataset.passwordToggle);
            if (!target) return;
            const visible = target.type === 'password';
            target.type = visible ? 'text' : 'password';
            button.textContent = visible ? 'Hide' : 'Show';
            button.setAttribute('aria-pressed', String(visible));
            button.setAttribute('aria-label', `${visible ? 'Hide' : 'Show'} ${target.id === 'cb-current-password' ? 'current' : target.id === 'cb-next-password' ? 'new' : 'confirmed'} password`);
        });
    });

    const newPassword = document.getElementById('cb-next-password');
    const confirm = document.getElementById('cb-confirm-next-password');
    const bar = document.getElementById('cb-next-strength-bar');
    const hint = document.getElementById('cb-new-strength');
    const newError = document.getElementById('cb-new-error');
    const confirmError = document.getElementById('cb-confirm-error');
    const current = document.getElementById('cb-current-password');
    const currentError = document.getElementById('cb-current-error');

    function strong(value) {
        return value.length >= 12 && value.length <= 64 && /[a-z]/.test(value) &&
            /[A-Z]/.test(value) && /\d/.test(value) && /[^A-Za-z0-9]/.test(value);
    }
    function refresh() {
        const value = newPassword.value;
        const meets = strong(value);
        const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(re => re.test(value)).length;
        const level = !value ? '' : meets ? 'Strong' : classes >= 3 && value.length >= 8 ? 'Medium' : 'Weak';
        bar.style.width = !level ? '0%' : level === 'Strong' ? '100%' : level === 'Medium' ? '60%' : '25%';
        bar.dataset.level = level.toLowerCase();
        hint.textContent = level ? `Strength: ${level} — ${meets ? 'Password meets the requirement.' : 'Strong required: 12–64 characters, uppercase, lowercase, number and symbol.'}` :
            'Use 12–64 characters with uppercase, lowercase, numbers and symbols.';
        if (newError.textContent && meets) newError.textContent = '';
        if (confirm.value && confirm.value === value) confirmError.textContent = '';
    }
    newPassword.addEventListener('input', refresh);
    confirm.addEventListener('input', () => {
        confirmError.textContent = confirm.value && confirm.value !== newPassword.value ? 'Passwords do not match.' : '';
    });
    current.addEventListener('input', () => { currentError.textContent = ''; });
    form.addEventListener('submit', event => {
        if (!current.value) {
            currentError.textContent = 'Enter your current password.';
        } else currentError.textContent = '';
        if (!strong(newPassword.value)) {
            newError.textContent = 'A Strong password is required.';
        } else newError.textContent = '';
        if (!confirm.value || newPassword.value !== confirm.value) {
            confirmError.textContent = !confirm.value ? 'Confirm your new password.' : 'Passwords do not match.';
        } else confirmError.textContent = '';
        const invalid = [currentError, newError, confirmError].find(e => e.textContent);
        if (invalid) {
            event.preventDefault();
            (invalid === currentError ? current : invalid === newError ? newPassword : confirm).focus();
        }
    });
    refresh();
})();
