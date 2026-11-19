/**
 * ConsultBook - Instructor schedule cancel confirmation.
 * This is a UI-only check; PHP still validates the user,
 * ownership, action, and CSRF token.
 */

document.addEventListener('submit', function (event) {
    const form = event.target;

    if (
        !(form instanceof HTMLFormElement) ||
        !form.classList.contains('cb-schedule-action-form')
    ) {
        return;
    }

    const button = event.submitter;

    // Complete should submit immediately. Confirm only Cancel.
    if (
        button &&
        button.name === 'action' &&
        button.value === 'cancel'
    ) {
        if (!window.confirm('Cancel this booking?')) {
            event.preventDefault();
        }
    }
});
