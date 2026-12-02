// ConsultBook: live username format and database availability feedback.
(() => {
    'use strict';

    const input = document.getElementById('username');
    const status = document.getElementById('username-status');
    if (!input || !status) return;

    const min = input.minLength > 0 ? input.minLength : 6;
    const max = input.maxLength > 0 ? input.maxLength : 20;
    let debounceTimer = null;
    let currentRequest = null;
    let changeNumber = 0;

    function show(message, color) {
        status.textContent = message;
        status.style.color = color;
    }

    input.addEventListener('input', () => {
        clearTimeout(debounceTimer);
        if (currentRequest) currentRequest.abort();
        const thisChange = ++changeNumber;
        const value = input.value;

        if (value.length === 0) {
            show('', '');
            return;
        }
        if (value.length < min) {
            show(`Username must have at least ${min} characters.`, '#c0392b');
            return;
        }
        if (value.length > max) {
            show(`Username cannot exceed ${max} characters.`, '#c0392b');
            return;
        }
        if (!/^[A-Za-z][A-Za-z0-9]*$/.test(value)) {
            show('Username must start with a letter and contain only letters and numbers.', '#c0392b');
            return;
        }

        show('Checking username availability…', '#657786');

        // Debounce keeps ordinary typing from producing a request per keystroke.
        debounceTimer = setTimeout(async () => {
            const controller = new AbortController();
            currentRequest = controller;
            try {
                const response = await fetch(
                    'check_username.php?username=' + encodeURIComponent(value),
                    {
                        method: 'GET',
                        credentials: 'same-origin',
                        cache: 'no-store',
                        signal: controller.signal
                    }
                );
                if (!response.ok) throw new Error('Check failed');
                const result = await response.json();

                // Do not show a stale result after the user changes the input.
                if (thisChange !== changeNumber || input.value !== value) return;

                if (result.valid === true && result.available === true) {
                    show('Username is available right now.', '#277a4d');
                } else if (result.valid === true && result.available === false) {
                    show('This username is already taken.', '#c0392b');
                } else {
                    throw new Error('Unexpected response');
                }
            } catch (error) {
                if (error.name === 'AbortError') return;
                if (thisChange === changeNumber) {
                    show('Unable to check availability. It will be checked when you submit.', '#b7791f');
                }
            } finally {
                if (currentRequest === controller) currentRequest = null;
            }
        }, 400);
    });

    // Revalidate a retained value after an unrelated form error.
    if (input.value) input.dispatchEvent(new Event('input'));
})();
