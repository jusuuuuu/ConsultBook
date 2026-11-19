(() => {
    'use strict';

    const overlay = document.getElementById('cb-idle-warning');

    if (!overlay) return;

    const countdown = document.getElementById(
        'cb-idle-countdown'
    );

    const stayButton = document.getElementById(
        'cb-stay-signed-in'
    );

    const errorBox = document.getElementById(
        'cb-idle-error'
    );

    const token = overlay.dataset.csrf;

    const warningSeconds =
        Number(overlay.dataset.warningSeconds) || 60;

    const initialSeconds =
        Number(overlay.dataset.remainingSeconds) || 0;

    let deadline = Date.now() + initialSeconds * 1000;

    let lastTouchAttempt = 0;
    let lastStatusCheck = 0;

    let touchPending = false;
    let statusPending = false;
    let leaving = false;
    let previouslyFocused = null;

    // ====================================
    // LOGOUT AFTER TIMEOUT
    // ====================================

    function signOutForTimeout() {
        if (leaving) return;

        leaving = true;

        window.location.replace(
            'logout.php?timeout=1'
        );
    }

    function remainingSeconds() {
        return Math.max(
            0,
            Math.ceil((deadline - Date.now()) / 1000)
        );
    }

    function displaySeconds(seconds) {
        const minutes = Math.floor(seconds / 60);
        const remaining = String(
            seconds % 60
        ).padStart(2, '0');

        return `${minutes}:${remaining}`;
    }

    // ====================================
    // WARNING DIALOG
    // ====================================

    function showWarning(seconds) {
        if (overlay.hidden) {
            previouslyFocused = document.activeElement;

            overlay.hidden = false;

            stayButton.focus();
        }

        countdown.textContent = displaySeconds(seconds);
    }

    function hideWarning() {
        if (overlay.hidden) return;

        overlay.hidden = true;
        errorBox.hidden = true;

        if (
            previouslyFocused &&
            typeof previouslyFocused.focus === 'function'
        ) {
            previouslyFocused.focus();
        }

        previouslyFocused = null;
    }

    // ====================================
    // CHECK SESSION WITHOUT RENEWING
    // ====================================

    async function getSessionStatus() {
        if (statusPending || leaving) return;

        statusPending = true;
        lastStatusCheck = Date.now();

        try {
            const response = await fetch(
                'session_activity.php',
                {
                    method: 'GET',
                    credentials: 'same-origin',
                    cache: 'no-store'
                }
            );

            if (response.status === 401) {
                signOutForTimeout();
                return;
            }

            if (!response.ok) {
                throw new Error(
                    'Session status unavailable'
                );
            }

            const data = await response.json();

            if (
                !data.ok ||
                !Number.isFinite(
                    Number(data.seconds_remaining)
                )
            ) {
                throw new Error(
                    'Invalid session response'
                );
            }

            deadline =
                Date.now() +
                Number(data.seconds_remaining) * 1000;

            updateDisplay();

        } catch (error) {
            // Never extend the timer if the server
            // could not confirm the session.
            if (remainingSeconds() === 0) {
                signOutForTimeout();
            }

        } finally {
            statusPending = false;
        }
    }

    // ====================================
    // REGISTER REAL USER ACTIVITY
    // ====================================

    async function registerActivity(force = false) {
        if (leaving || touchPending) return;

        const now = Date.now();

        // Avoid excessive requests.
        // Allow one routine update every 20 seconds.
        if (
            !force &&
            now - lastTouchAttempt < 20000
        ) {
            return;
        }

        lastTouchAttempt = now;
        touchPending = true;

        try {
            const response = await fetch(
                'session_activity.php',
                {
                    method: 'POST',
                    credentials: 'same-origin',
                    cache: 'no-store',

                    headers: {
                        'Content-Type':
                            'application/x-www-form-urlencoded'
                    },

                    body: new URLSearchParams({
                        csrf_token: token
                    }).toString()
                }
            );

            if (response.status === 401) {
                signOutForTimeout();
                return;
            }

            if (!response.ok) {
                throw new Error(
                    'Activity could not be confirmed'
                );
            }

            const data = await response.json();

            if (
                !data.ok ||
                !Number.isFinite(
                    Number(data.seconds_remaining)
                )
            ) {
                throw new Error(
                    'Invalid session response'
                );
            }

            // Renew only after the server confirms it.
            deadline =
                Date.now() +
                Number(data.seconds_remaining) * 1000;

            errorBox.hidden = true;
            hideWarning();

        } catch (error) {

            errorBox.textContent =
                'Unable to renew your session. ' +
                'Check your connection and try again.';

            errorBox.hidden = false;

        } finally {
            touchPending = false;
        }
    }

    // ====================================
    // UPDATE THE COUNTDOWN
    // ====================================

    function updateDisplay() {
        if (leaving) return;

        const remaining = remainingSeconds();

        if (remaining === 0) {
            getSessionStatus();
            return;
        }

        if (remaining <= warningSeconds) {

            showWarning(remaining);

            // Confirm whether another browser tab
            // has kept the same session active.
            if (
                !statusPending &&
                Date.now() - lastStatusCheck >= 30000
            ) {
                getSessionStatus();
            }

        } else {
            hideWarning();
        }
    }

    // ====================================
    // USER INTERACTION LISTENERS
    // ====================================

    function onRealActivity(event) {
        // The warning buttons have their own handling.
        if (
            event.target.closest &&
            event.target.closest('#cb-idle-warning')
        ) {
            return;
        }

        registerActivity();
    }

    document.addEventListener(
        'pointerdown',
        onRealActivity,
        { passive: true }
    );

    document.addEventListener(
        'keydown',
        onRealActivity
    );

    document.addEventListener(
        'scroll',
        onRealActivity,
        {
            passive: true,
            capture: true
        }
    );

    document.addEventListener(
        'touchstart',
        onRealActivity,
        { passive: true }
    );

    // Explicitly stay signed in
    stayButton.addEventListener('click', () => {
        registerActivity(true);
    });

    // Recheck when returning to a background tab
    document.addEventListener(
        'visibilitychange',
        () => {
            if (!document.hidden) {
                getSessionStatus();
            }
        }
    );

    window.addEventListener(
        'pageshow',
        () => getSessionStatus()
    );

    updateDisplay();

    window.setInterval(updateDisplay, 1000);

})();
