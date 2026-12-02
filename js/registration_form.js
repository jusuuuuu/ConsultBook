/*
 * ConsultBook - Registration Form
 * - ID formatting and CAPTCHA refresh
 * - Immediate field feedback (server validation remains authoritative)
 * - Live ID/email availability, alongside existing username availability
 * - Registration section progress
 */
document.addEventListener('DOMContentLoaded', function () {
    'use strict';

    const form = document.getElementById('regForm');
    if (!form) return;

    function field(name) {
        return form.elements.namedItem(name);
    }

    // Keep the existing ID formatting behavior.
    const studentId = field('student_id');
    if (studentId) {
        studentId.addEventListener('input', function () {
            const digits = studentId.value.replace(/\D/g, '').slice(0, 8);
            studentId.value = digits.length > 4
                ? digits.slice(0, 4) + '-' + digits.slice(4)
                : digits;
        });
    }

    const captchaImage = document.getElementById('registrationCaptcha');
    if (captchaImage) {
        captchaImage.addEventListener('click', function () {
            captchaImage.src = 'captcha.php?refresh=' + Date.now();
        });
    }

    // Reuse any server-rendered field error instead of adding a second one.
    function showFeedback(name, message, isError = true) {
        const input = field(name);
        if (!input) return;

        let element = document.getElementById('reg-error-' + name);
        if (!element) {
            element = document.createElement('small');
            element.id = 'reg-error-' + name;
            element.className = 'error-text';
            element.setAttribute('role', 'alert');
            element.setAttribute('aria-live', 'polite');
            const group = input.closest('.form-group') ||
                input.closest('.checkbox-group') || form;
            group.appendChild(element);
        }

        element.textContent = message;
        element.style.display = message ? '' : 'none';
        element.style.color = message && !isError ? '#b7791f' : '';
        input.setAttribute('aria-invalid', message && isError ? 'true' : 'false');

        const describedBy = (input.getAttribute('aria-describedby') || '')
            .split(/\s+/).filter(Boolean);
        if (!describedBy.includes(element.id)) {
            input.setAttribute('aria-describedby',
                describedBy.concat(element.id).join(' '));
        }
    }

    function nameError(name, label, required) {
        const value = field(name).value.trim();
        if (!value) return required ? label + ' is required.' : '';
        if (value.length < 2 || value.length > 50) {
            return label + ' must be between 2 and 50 characters.';
        }
        if (/[0-9]/.test(value)) return 'Numbers are not allowed in ' + label + '.';
        if (/[^A-Za-z ]/.test(value)) return 'Special characters are not allowed in ' + label + '.';
        if (value.includes('  ')) return 'Double space is not allowed in ' + label + '.';
        if (/([A-Za-z])\1{2}/i.test(value)) {
            return 'Three consecutive identical letters are not allowed in ' + label + '.';
        }
        if (value.toUpperCase() === value) {
            return 'Do not use all capital letters in ' + label + '.';
        }
        if (!/^[A-Z]/.test(value)) {
            return 'First letter of ' + label + ' must be capital.';
        }
        if (!/^[A-Z][a-z]*(?: [A-Z][a-z]*)*$/.test(value)) {
            return 'Capitalize the first letter of each word in ' + label + ', the rest lowercase.';
        }
        return '';
    }

    function selectedQuestionsError(name) {
        const current = field(name).value;
        if (!current) return 'Please choose a security question.';
        const values = [1, 2, 3].map(n => field('q' + n + '_id').value);
        const firstOccurrence = values.indexOf(current);
        const index = Number(name[1]) - 1;
        if (firstOccurrence !== index) return 'Choose a different security question.';
        return '';
    }

    function validationMessage(name) {
        const input = field(name);
        if (!input) return '';
        const value = typeof input.value === 'string' ? input.value.trim() : '';

        switch (name) {
            case 'student_id':
                return /^\d{4}-\d{4}$/.test(value)
                    ? '' : 'ID Number must follow the format xxxx-xxxx.';
            case 'birthdate':
                // registration_age.js already checks date validity and the 18+ rule.
                return value ? '' : 'Please enter a valid birthdate.';
            case 'first_name': return nameError(name, 'First Name', true);
            case 'middle_name': return nameError(name, 'Middle Name', false);
            case 'last_name': return nameError(name, 'Family Name', true);
            case 'name_ext':
                return ['', 'Jr.', 'Sr.', 'Other'].includes(value)
                    ? '' : 'Please choose a valid name extension.';
            case 'name_ext_other':
                return field('name_ext').value !== 'Other' ||
                    ['I', 'II', 'III', 'IV', 'IX', 'X'].includes(value)
                    ? '' : 'Name Extension must be I, II, III, IV, IX, or X.';
            case 'department':
                return ['CBA', 'CEIT', 'CIT', 'CTE', 'CTHM'].includes(value)
                    ? '' : 'Please select a valid department.';
            case 'contact':
                return /^09\d{9}$/.test(value)
                    ? '' : 'Contact number must be 11 digits and start with 09.';
            case 'mode':
                return ['Face-to-Face', 'Online'].includes(value)
                    ? '' : 'Please select a valid consultation mode.';
            case 'email':
                if (!value || value.length > 100 || !input.validity.valid ||
                    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
                    return 'Please enter a valid email address (100 characters maximum).';
                }
                return '';
            case 'q1_id': case 'q2_id': case 'q3_id':
                return selectedQuestionsError(name);
            case 'q1_ans': case 'q2_ans': case 'q3_ans':
                return value.length >= 2 && value.length <= 50 &&
                    /^[A-Za-z]+(?: [A-Za-z]+)*$/.test(value)
                    ? '' : 'Answer must be 2-50 characters, using letters and single spaces only.';
            case 'captcha':
                // Only the format can be checked here. PHP verifies the actual code.
                return /^[A-Za-z0-9]{5}$/.test(value)
                    ? '' : 'Enter the 5 letters or numbers shown in the CAPTCHA.';
            case 'privacy':
                return input.checked ? '' : 'You must agree to the Privacy Notice to register.';
            default: return '';
        }
    }

    const checkedFields = new Set([
        'student_id', 'birthdate', 'first_name', 'middle_name', 'last_name',
        'name_ext', 'name_ext_other', 'department', 'contact', 'mode',
        'email', 'q1_id', 'q2_id', 'q3_id',
        'q1_ans', 'q2_ans', 'q3_ans', 'captcha', 'privacy'
    ]);

    function validateField(name) {
        if (!checkedFields.has(name)) return '';
        let message = validationMessage(name);
        // Keep a duplicate error visible after blur or another submit attempt.
        if (!message && availability[name] === false) {
            message = name === 'email'
                ? 'This email is already registered.'
                : 'This ID Number is already registered.';
        }
        // Birthdate has a separate live underage/invalid-date message.
        showFeedback(name, message);
        return message;
    }

    // The existing username script handles its own format and availability.
    // This adds only ID-number and email duplicate checks.
    const availability = { student_id: null, email: null };
    const requests = {
        student_id: { version: 0, timer: null, controller: null },
        email: { version: 0, timer: null, controller: null }
    };

    function checkAvailability(name) {
        const request = requests[name];
        if (!request) return;

        request.version++;
        const version = request.version;
        clearTimeout(request.timer);
        if (request.controller) request.controller.abort();
        request.controller = null;
        availability[name] = null;

        if (validationMessage(name)) {
            updateProgress();
            return;
        }
        const value = field(name).value.trim();
        request.timer = setTimeout(async () => {
            const controller = new AbortController();
            request.controller = controller;
            try {
                const params = new URLSearchParams({ field: name, value: value });
                const response = await fetch('check_username.php?' + params, {
                    method: 'GET',
                    credentials: 'same-origin',
                    cache: 'no-store',
                    signal: controller.signal
                });
                if (!response.ok) throw new Error('Availability check failed');
                const result = await response.json();
                if (request.version !== version || field(name).value.trim() !== value) return;
                if (result.valid !== true || typeof result.available !== 'boolean') {
                    throw new Error('Invalid availability response');
                }
                availability[name] = result.available;
                showFeedback(name, result.available ? '' : result.message);
            } catch (error) {
                if (error.name === 'AbortError' || request.version !== version) return;
                showFeedback(name, 'Unable to check availability. It will be checked on submit.', false);
            } finally {
                if (request.controller === controller) request.controller = null;
                updateProgress();
            }
        }, 400);
        updateProgress();
    }

    function onFieldChange(event) {
        const name = event.target.name;
        if (name === 'username') {
            // Clear any previous server error; username_availability.js shows live status.
            showFeedback('username', '');
            return;
        }
        if (checkedFields.has(name)) {
            validateField(name);
            if (requests[name]) checkAvailability(name);
            if (name === 'name_ext') validateField('name_ext_other');
            if (name === 'q1_id' || name === 'q2_id' || name === 'q3_id') {
                [1, 2, 3].forEach(n => {
                    const questionName = 'q' + n + '_id';
                    if (field(questionName).value) validateField(questionName);
                });
            }
        }
    }

    form.addEventListener('input', onFieldChange);
    // Text inputs already fire 'input'; do not repeat an availability request
    // on blur (the browser also fires 'change' for text fields then).
    form.addEventListener('change', event => {
        if (event.target.matches('select, input[type="checkbox"], input[type="date"]')) {
            onFieldChange(event);
        }
    });
    form.addEventListener('focusout', event => {
        if (checkedFields.has(event.target.name)) {
            validateField(event.target.name);
        }
    });

    // Native required/pattern checks may prevent the submit event altogether.
    form.addEventListener('invalid', event => {
        const name = event.target.name;
        if (checkedFields.has(name)) validateField(name);
        if (name === 'password' || name === 'repassword') {
            event.target.dispatchEvent(new Event('input', { bubbles: false }));
        }
        if (name === 'username' && !field('username').value) {
            showFeedback('username', 'Username is required.');
        }
    }, true);

    // ==========================================
    // REGISTRATION SECTION PROGRESS (existing UI)
    // ==========================================
    const steps = Array.from(document.querySelectorAll(
        '.cb-register-steps .cb-register-step'
    ));
    if (steps.length !== 5) return;

    function filledAndValid(name) {
        const element = field(name);
        return !!element && typeof element.value === 'string' &&
            element.value.trim() !== '' && element.checkValidity();
    }

    function strongEnough(value) {
        if (value.length < 12 || value.length > 64) return false;
        const groups = [
            /[a-z]/.test(value), /[A-Z]/.test(value),
            /[0-9]/.test(value), /[^A-Za-z0-9]/.test(value)
        ];
        return groups.every(Boolean);
    }

    function updateProgress() {
        const age = field('age');
        const nameExtension = field('name_ext');
        const password = field('password');
        const confirmation = field('repassword');
        const username = field('username');
        const usernameStatus = document.getElementById('username-status');
        const privacy = field('privacy');
        const captcha = field('captcha');
        const usernameAvailable = usernameStatus &&
            usernameStatus.textContent.trim() === 'Username is available right now.';

        const personal =
            filledAndValid('student_id') &&
            /^\d{4}-\d{4}$/.test(studentId ? studentId.value : '') &&
            availability.student_id !== false &&
            filledAndValid('birthdate') && age && Number(age.value) >= 18 &&
            filledAndValid('first_name') && filledAndValid('last_name') &&
            !validationMessage('first_name') &&
            !validationMessage('middle_name') &&
            !validationMessage('last_name') &&
            (!nameExtension || nameExtension.value !== 'Other' ||
                filledAndValid('name_ext_other'));

        const system = filledAndValid('department') &&
            filledAndValid('contact') &&
            /^09\d{9}$/.test(field('contact').value.trim()) &&
            filledAndValid('mode');

        const credentials =
            filledAndValid('email') && !validationMessage('email') &&
            availability.email !== false &&
            filledAndValid('username') &&
            /^[A-Za-z][A-Za-z0-9]{5,19}$/.test(username.value.trim()) &&
            usernameAvailable && filledAndValid('password') &&
            strongEnough(password.value) && filledAndValid('repassword') &&
            confirmation.value === password.value;

        const selectedQuestions = [1, 2, 3].map(n => field('q' + n + '_id').value);
        const questions = [1, 2, 3].every(n =>
            filledAndValid('q' + n + '_id') && filledAndValid('q' + n + '_ans') &&
            !validationMessage('q' + n + '_ans')
        ) && new Set(selectedQuestions).size === 3;

        const verification = captcha && /^[A-Za-z0-9]{5}$/.test(captcha.value.trim()) &&
            privacy && privacy.checked;

        [personal, system, credentials, questions, verification].forEach((complete, index) => {
            const step = steps[index];
            step.classList.toggle('is-complete', Boolean(complete));
            const label = step.textContent.trim().replace(/\s+/g, ' ');
            step.setAttribute('aria-label', label + (complete ? ' — completed' : ' — incomplete'));
        });
    }

    form.addEventListener('input', updateProgress);
    form.addEventListener('change', updateProgress);
    const usernameStatus = document.getElementById('username-status');
    if (usernameStatus && typeof MutationObserver !== 'undefined') {
        new MutationObserver(updateProgress).observe(usernameStatus, {
            childList: true,
            characterData: true,
            subtree: true
        });
    }

    // Recheck values retained following a server-side error.
    ['student_id', 'email'].forEach(name => {
        if (field(name).value && !validationMessage(name)) checkAvailability(name);
    });
    updateProgress();
    window.requestAnimationFrame(updateProgress);

    // Five fixed pages; the same form is submitted only on the last page.
    const panels = Array.from(form.querySelectorAll('.cb-register-panel'));
    const nextButton = document.getElementById('cb-wizard-next');
    const backButton = document.getElementById('cb-wizard-back');
    const submitButton = document.getElementById('cb-wizard-submit');
    const counter = document.getElementById('cb-wizard-counter');
    const title = document.getElementById('cb-wizard-title');
    const description = document.getElementById('cb-wizard-description');
    const progressBar = document.getElementById('cb-wizard-progress');
    const progressFill = document.getElementById('cb-wizard-progress-fill');
    const navigationNote = document.getElementById('cb-wizard-navigation-note');

    if (panels.length !== 5 || !nextButton || !backButton || !submitButton) return;

    const wizardSteps = [
        { title: "Let's get to know you", description: 'Start with a few personal details so we can set up your account.' },
        { title: 'Your campus details', description: 'Tell us how to reach you and the type of consultation you prefer.' },
        { title: 'Secure your account', description: 'Choose your login information and a strong password.' },
        { title: 'Add an extra layer of security', description: 'Choose three different recovery questions and enter your answers.' },
        { title: 'One final check', description: 'Complete verification and review the Privacy Notice to finish registration.' }
    ];

    let currentStep = 0;
    // Browser native validation cannot focus controls inside hidden pages. We
    // validate the visible page ourselves, keeping all required fields enabled
    // so their values still reach the existing PHP validation and OTP flow.
    form.noValidate = true;
    form.classList.add('cb-wizard-enabled');
    document.body.classList.add('cb-wizard-enabled');

    function showStep(index, focusHeading = false) {
        currentStep = Math.max(0, Math.min(index, panels.length - 1));
        panels.forEach((panel, n) => {
            const active = n === currentStep;
            panel.hidden = !active;
            panel.classList.toggle('is-active', active);
            // Hidden attribute keeps inactive controls out of keyboard navigation.
        });
        steps.forEach((step, n) => {
            step.classList.toggle('is-current', n === currentStep);
            if (n === currentStep) step.setAttribute('aria-current', 'step');
            else step.removeAttribute('aria-current');
        });

        const info = wizardSteps[currentStep];
        counter.textContent = `STEP ${String(currentStep + 1).padStart(2, '0')} / 05`;
        title.textContent = info.title;
        description.textContent = info.description;
        navigationNote.textContent = `Step ${currentStep + 1} of ${panels.length}`;
        progressBar.setAttribute('aria-valuenow', String(currentStep + 1));
        progressFill.style.width = `${(currentStep + 1) / panels.length * 100}%`;
        backButton.hidden = currentStep === 0;
        nextButton.hidden = currentStep === panels.length - 1;
        submitButton.hidden = currentStep !== panels.length - 1;
        panels[currentStep].scrollTop = 0;
        if (focusHeading) {
            title.setAttribute('tabindex', '-1');
            title.focus({ preventScroll: true });
        }
        updateProgress();
    }

    function validateStep(index) {
        const panel = panels[index];
        let firstInvalid = null;
        for (const input of panel.querySelectorAll('input, select, textarea')) {
            if (input.disabled || input.type === 'hidden' || input.readOnly ||
                input.closest('#name_ext_other_group[hidden]')) continue;

            const name = input.name;
            let invalid = false;
            if (checkedFields.has(name)) {
                invalid = Boolean(validateField(name));
            }

            if (!input.checkValidity()) invalid = true;

            if (name === 'birthdate') {
                const age = field('age');
                if (!age || !age.value || Number(age.value) < 18) invalid = true;
            }
            if (name === 'username') {
                const status = document.getElementById('username-status');
                const message = status ? status.textContent.trim() : '';
                if (!input.value.trim()) showFeedback('username', 'Username is required.');
                if (message === 'This username is already taken.' ||
                    message === 'Checking username availability…') invalid = true;
            }
            if (name === 'password') {
                invalid = invalid || !strongEnough(input.value);
                if (invalid) input.dispatchEvent(new Event('input'));
            }
            if (name === 'repassword' && input.value !== field('password').value) {
                invalid = true;
                input.dispatchEvent(new Event('input'));
            }
            if (invalid && !firstInvalid) firstInvalid = input;
        }
        if (firstInvalid) {
            if (index === currentStep) firstInvalid.focus({ preventScroll: false });
            return false;
        }
        return true;
    }

    function attemptNext() {
        if (validateStep(currentStep)) showStep(currentStep + 1, true);
    }

    nextButton.addEventListener('click', attemptNext);
    backButton.addEventListener('click', () => showStep(currentStep - 1, true));

    form.addEventListener('submit', event => {
        // Enter on a text input also submits a form. Treat it as Continue until
        // the last page so a partial registration is never posted prematurely.
        if (currentStep !== panels.length - 1) {
            event.preventDefault();
            attemptNext();
            return;
        }

        for (let index = 0; index < panels.length; index++) {
            // Check all sections, including edits made after visiting a step.
            if (!validateStep(index)) {
                event.preventDefault();
                showStep(index);
                const firstInvalid = Array.from(panels[index].querySelectorAll('input, select, textarea'))
                    .find(el => el.getAttribute('aria-invalid') === 'true' ||
                        (el.required && !el.checkValidity()));
                if (firstInvalid) firstInvalid.focus();
                return;
            }
        }
        // CAPTCHA answer, uniqueness and all other security checks are still
        // verified by PHP. Only PHP can create the account and issue an OTP.
    });

    // Show the relevant page when PHP returned a field-specific error.
    const initialErrorStep = panels.findIndex(panel =>
        Array.from(panel.querySelectorAll('.error-text')).some(el => el.textContent.trim()) ||
        (panel.querySelector('#reg-strength-label') &&
            panel.querySelector('#reg-strength-label').dataset.serverError));
    showStep(initialErrorStep < 0 ? 0 : initialErrorStep);
});
