/**
 * ConsultBook - Registration birthdate and live age display
 * UI assistance only. PHP always recalculates age independently.
 */
(() => {
    'use strict';

    function initializeRegistrationAge() {
        const birthdateInput = document.getElementById('birthdate');
        const ageInput = document.getElementById('age');
        const feedback = document.getElementById('age-feedback');

        if (!birthdateInput || !ageInput) return;

        // The field must never be editable by ordinary users.
        ageInput.readOnly = true;

        function updateAge() {
            ageInput.value = '';
            if (feedback) feedback.textContent = '';

            const value = birthdateInput.value;
            if (!value) return;

            const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
            if (!match) {
                if (feedback) feedback.textContent = 'Please enter a valid birthdate.';
                return;
            }

            const year = Number(match[1]);
            const month = Number(match[2]);
            const day = Number(match[3]);

            // setFullYear avoids Date's special treatment of years 0-99.
            const birthday = new Date(0);
            birthday.setFullYear(year, month - 1, day);
            birthday.setHours(0, 0, 0, 0);

            if (
                birthday.getFullYear() !== year ||
                birthday.getMonth() !== month - 1 ||
                birthday.getDate() !== day
            ) {
                if (feedback) feedback.textContent = 'Please enter a valid birthdate.';
                return;
            }

            const now = new Date();
            const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());

            if (birthday > today) {
                if (feedback) feedback.textContent = 'Birthdate cannot be in the future.';
                return;
            }

            let years = today.getFullYear() - year;
            if (
                today.getMonth() + 1 < month ||
                (today.getMonth() + 1 === month && today.getDate() < day)
            ) {
                years--;
            }

            ageInput.value = String(years);

            if (years < 18 && feedback) {
                feedback.textContent = 'You must be at least 18 years old to register.';
            }
        }

        birthdateInput.addEventListener('input', updateAge);
        birthdateInput.addEventListener('change', updateAge);
        updateAge();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initializeRegistrationAge);
    } else {
        initializeRegistrationAge();
    }
})();
