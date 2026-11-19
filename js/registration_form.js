/*
 * ConsultBook - Registration Form
 *
 * Handles:
 * 1. ID Number formatting
 * 2. CAPTCHA image refreshing
 * 3. Live registration section progress
 *
 * PHP remains responsible for final validation.
 */

document.addEventListener('DOMContentLoaded', function () {
    'use strict';

    const form = document.getElementById('regForm');

    if (!form) return;

    // ==========================================
    // 1. ID NUMBER FORMATTING
    // ==========================================

    const studentId = document.getElementById('student_id');

    if (studentId) {
        studentId.addEventListener('input', function () {
            let value = studentId.value
                .replace(/\D/g, '')
                .slice(0, 8);

            if (value.length > 4) {
                value = value.slice(0, 4)
                    + '-'
                    + value.slice(4);
            }

            studentId.value = value;
        });
    }

    // ==========================================
    // 2. CAPTCHA REFRESH
    // ==========================================

    const captchaImage = document.getElementById(
        'registrationCaptcha'
    );

    if (captchaImage) {
        captchaImage.addEventListener('click', function () {
            captchaImage.src =
                'captcha.php?refresh=' + Date.now();
        });
    }

    // ==========================================
    // 3. REGISTRATION SECTION PROGRESS
    // ==========================================

    const steps = Array.from(
        document.querySelectorAll(
            '.cb-register-steps .cb-register-step'
        )
    );

    if (steps.length !== 5) return;

    function field(name) {
        return form.elements.namedItem(name);
    }

    function filledAndValid(name) {
        const element = field(name);

        return !!element &&
            typeof element.value === 'string' &&
            element.value.trim() !== '' &&
            typeof element.checkValidity === 'function' &&
            element.checkValidity();
    }

    function strongEnough(value) {
        if (value.length < 8 || value.length > 64) {
            return false;
        }

        const groups = [
            /[a-z]/.test(value),
            /[A-Z]/.test(value),
            /[0-9]/.test(value),
            /[^A-Za-z0-9]/.test(value)
        ];

        return groups.filter(Boolean).length >= 3;
    }

    function updateProgress() {

        const age = field('age');
        const nameExtension = field('name_ext');
        const password = field('password');
        const confirmation = field('repassword');
        const username = field('username');

        const usernameStatus = document.getElementById(
            'username-status'
        );

        const privacy = field('privacy');
        const captcha = field('captcha');

        // Wait for the existing username availability check.
        const usernameAvailable =
            usernameStatus &&
            usernameStatus.textContent.trim() ===
                'Username is available right now.';

        // --------------------------------------
        // SECTION 1: PERSONAL INFORMATION
        // --------------------------------------

        const personal =
            filledAndValid('student_id') &&
            /^\d{4}-\d{4}$/.test(
                studentId ? studentId.value : ''
            ) &&
            filledAndValid('birthdate') &&
            age &&
            Number(age.value) >= 18 &&
            filledAndValid('first_name') &&
            filledAndValid('last_name') &&
            (
                !nameExtension ||
                nameExtension.value !== 'Other' ||
                filledAndValid('name_ext_other')
            );

        // --------------------------------------
        // SECTION 2: SYSTEM INFORMATION
        // --------------------------------------

        const system =
            filledAndValid('department') &&
            filledAndValid('contact') &&
            /^09\d{9}$/.test(
                field('contact').value.trim()
            ) &&
            filledAndValid('mode');

        // --------------------------------------
        // SECTION 3: ACCOUNT CREDENTIALS
        // --------------------------------------

        const credentials =
            filledAndValid('email') &&
            filledAndValid('username') &&
            /^[A-Za-z][A-Za-z0-9]{6,19}$/.test(
                username.value.trim()
            ) &&
            usernameAvailable &&
            filledAndValid('password') &&
            strongEnough(password.value) &&
            filledAndValid('repassword') &&
            confirmation.value === password.value;

        // --------------------------------------
        // SECTION 4: SECURITY QUESTIONS
        // --------------------------------------

        const questions = [1, 2, 3].every(
            function (number) {
                return filledAndValid(
                    'q' + number + '_ans'
                );
            }
        );

        // --------------------------------------
        // SECTION 5: VERIFICATION
        // --------------------------------------

        const verification =
            captcha &&
            /^[A-Za-z0-9]{5}$/.test(
                captcha.value.trim()
            ) &&
            privacy &&
            privacy.checked;

        // --------------------------------------
        // UPDATE THE SIDEBAR NUMBERS
        // --------------------------------------

        [
            personal,
            system,
            credentials,
            questions,
            verification
        ].forEach(function (complete, index) {

            const step = steps[index];

            step.classList.toggle(
                'is-complete',
                Boolean(complete)
            );

            const label = step.textContent
                .trim()
                .replace(/\s+/g, ' ');

            step.setAttribute(
                'aria-label',
                label + (
                    complete
                        ? ' — completed'
                        : ' — incomplete'
                )
            );
        });
    }

    // Update whenever the user types or selects.
    form.addEventListener('input', updateProgress);
    form.addEventListener('change', updateProgress);

    // Update when the asynchronous username check finishes.
    const usernameStatus = document.getElementById(
        'username-status'
    );

    if (
        usernameStatus &&
        typeof MutationObserver !== 'undefined'
    ) {
        new MutationObserver(updateProgress).observe(
            usernameStatus,
            {
                childList: true,
                characterData: true,
                subtree: true
            }
        );
    }

    updateProgress();

    // Recheck after other form scripts initialize.
    window.requestAnimationFrame(updateProgress);
});
