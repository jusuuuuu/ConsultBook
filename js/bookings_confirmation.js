
/*
 * ConsultBook - Booking Cancellation Confirmation
 *
 * Provides confirmation before cancelling bookings.
 * The server continues to handle authorization,
 * ownership verification, and CSRF validation.
 */

document.addEventListener('submit', function (event) {
    const form = event.target;

    // Apply only to cancellation forms.
    if (
        !(form instanceof HTMLFormElement) ||
        !form.classList.contains('cb-cancel-form')
    ) {
        return;
    }

    // Ask the student to confirm the cancellation.
    const confirmed = window.confirm(
        'Are you sure you want to cancel this booking?'
    );

    // Stop the form submission if the student selects Cancel.
    if (!confirmed) {
        event.preventDefault();
    }
});
