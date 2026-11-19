<?php
require_once __DIR__ . '/php/session.php';

// Only authenticated instructors can access this page
if (!isset($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

if (($_SESSION['role'] ?? null) !== 'instructor') {
    header('Location: dashboard.php');
    exit;
}

// Load the shared header after authorization
require_once __DIR__ . '/header.php';

// Only instructors can access this page
if ($_SESSION['role'] !== 'instructor') {
    header('Location: dashboard.php');
    exit;
}

$message = '';
$messageType = 'success';
$csrf = generateCSRF();

// Handle Instructor Cancel or Complete actions
if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    isset($_POST['action'], $_POST['booking_id'])
) {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity(
            $conn,
            'CSRF_REJECTED',
            $current_username,
            $current_user_id,
            'Invalid schedule action CSRF token.'
        );

        http_response_code(403);
        exit('CSRF Error');
    }

    $booking_id = filter_var(
        $_POST['booking_id'],
        FILTER_VALIDATE_INT
    );

    $action = $_POST['action'];

    // Validate the booking ID and requested action
    if (
        $booking_id === false ||
        $booking_id <= 0 ||
        !in_array($action, ['cancel', 'complete'], true)
    ) {
        $message = "Invalid booking or action.";
        $messageType = "error";

    } else {
        $transaction_started = false;

        try {
            if (!$conn->begin_transaction()) {
                throw new RuntimeException(
                    "Could not start transaction."
                );
            }

            $transaction_started = true;

            // Lock the booking and verify instructor ownership
            // Only confirmed bookings can be changed
            $check = $conn->prepare("
                SELECT availability_id
                FROM bookings
                WHERE booking_id = ?
                  AND instructor_id = ?
                  AND status = 'confirmed'
                FOR UPDATE
            ");

            $check->bind_param(
                "ii",
                $booking_id,
                $current_user_id
            );

            $check->execute();

            $booking = $check->get_result()->fetch_assoc();
            $check->close();

            if (!$booking) {
                throw new RuntimeException(
                    "Booking not found or no longer confirmed."
                );
            }

            $availability_id = (int)$booking['availability_id'];

            $new_status = (
                $action === 'cancel'
                ? 'cancelled'
                : 'completed'
            );

            // Update only a confirmed booking belonging
            // to the authenticated instructor
            $update = $conn->prepare("
                UPDATE bookings
                SET status = ?
                WHERE booking_id = ?
                  AND instructor_id = ?
                  AND status = 'confirmed'
            ");

            $update->bind_param(
                "sii",
                $new_status,
                $booking_id,
                $current_user_id
            );

            $update->execute();

            $updated = $update->affected_rows;
            $update->close();

            if ($updated !== 1) {
                throw new RuntimeException(
                    "Booking status update failed."
                );
            }

            // Release the availability slot only on cancellation
            if ($action === 'cancel') {
                $free = $conn->prepare("
                    UPDATE availability
                    SET is_booked = 0
                    WHERE availability_id = ?
                      AND is_booked = 1
                ");

                $free->bind_param(
                    "i",
                    $availability_id
                );

                $free->execute();

                $freed = $free->affected_rows;
                $free->close();

                if ($freed !== 1) {
                    throw new RuntimeException(
                        "Could not release availability slot."
                    );
                }
            }

            // Save all changes together
            if (!$conn->commit()) {
                throw new RuntimeException(
                    "Could not commit transaction."
                );
            }

            $transaction_started = false;

            if ($action === 'cancel') {
                $message = "Booking cancelled and slot freed.";
            } else {
                $message = "Booking marked as completed.";
            }

            $messageType = "success";

        } catch (Throwable $e) {

            if ($transaction_started) {
                try {
                    $conn->rollback();
                } catch (Throwable $rollbackError) {
                    error_log(
                        "Instructor rollback error: " .
                        $rollbackError->getMessage()
                    );
                }
            }

            error_log(
                "Instructor booking action error: " .
                $e->getMessage()
            );

            $message = "Unable to update this booking. It may already have been changed.";
            $messageType = "error";
        }
    }
}

// Fetch bookings for this instructor
$query = "
    SELECT
        b.booking_id,
        b.topic,
        b.status,
        a.available_date,
        a.start_time,
        a.end_time,
        u.first_name,
        u.last_name,
        u.email
    FROM bookings b
    JOIN availability a
        ON b.availability_id = a.availability_id
    JOIN users u
        ON b.student_id = u.id
    WHERE b.instructor_id = ?
    ORDER BY
        a.available_date ASC,
        a.start_time ASC
";

$stmt = $conn->prepare($query);
$stmt->bind_param("i", $current_user_id);
$stmt->execute();

$bookings = $stmt->get_result();
?>

<h1>My Schedule</h1>

<p class="muted">
    View and manage your student consultations.
</p>

<?php if ($message): ?>

    <div
        class="form-feedback <?= $messageType ?> cb-schedule-feedback"
    >
        <?= htmlspecialchars($message) ?>
    </div>

<?php endif; ?>

<div class="cb-filter-tabs" data-cb-filter-tabs data-cb-target="cb-schedule-table" hidden aria-label="Filter consultations by status">
    <button type="button" class="cb-filter-tab" data-cb-filter="all" aria-pressed="true">All <span class="cb-filter-count" data-cb-count="all">0</span></button>
    <button type="button" class="cb-filter-tab" data-cb-filter="upcoming" aria-pressed="false">Upcoming <span class="cb-filter-count" data-cb-count="upcoming">0</span></button>
    <button type="button" class="cb-filter-tab" data-cb-filter="completed" aria-pressed="false">Completed <span class="cb-filter-count" data-cb-count="completed">0</span></button>
    <button type="button" class="cb-filter-tab" data-cb-filter="cancelled" aria-pressed="false">Cancelled <span class="cb-filter-count" data-cb-count="cancelled">0</span></button>
</div>
<div class="card">

    <table id="cb-schedule-table" class="data-table">

        <thead>
            <tr>
                <th>Date</th>
                <th>Time</th>
                <th>Student</th>
                <th>Email</th>
                <th>Topic</th>
                <th>Status</th>
                <th>Action</th>
            </tr>
        </thead>

        <tbody>

            <?php if ($bookings->num_rows === 0): ?>

                <tr>
                    <td colspan="7" class="cb-schedule-empty">
                        No consultations booked yet.
                    </td>
                </tr>

            <?php else: ?>

                <?php while ($row = $bookings->fetch_assoc()): ?>

                    <tr
                        data-cb-status="<?= htmlspecialchars((string)$row['status'], ENT_QUOTES, 'UTF-8') ?>"
                        data-cb-start="<?= htmlspecialchars((string)$row['available_date'] . 'T' . (string)$row['start_time'], ENT_QUOTES, 'UTF-8') ?>"
                    >

                        <td>
                            <?= date(
                                'M j, Y',
                                strtotime($row['available_date'])
                            ) ?>
                        </td>

                        <td>
                            <?= date(
                                'h:i A',
                                strtotime($row['start_time'])
                            ) ?>
                            -
                            <?= date(
                                'h:i A',
                                strtotime($row['end_time'])
                            ) ?>
                        </td>

                        <td>
                            <?= htmlspecialchars(
                                $row['first_name'] . ' ' . $row['last_name']
                            ) ?>
                        </td>

                        <td>
                            <?= htmlspecialchars($row['email']) ?>
                        </td>

                        <td>
                            <?= htmlspecialchars($row['topic']) ?>
                        </td>

                        <td>
                            <span
                                class="cb-schedule-status"
                                data-status="<?= htmlspecialchars(
                                    $row['status'],
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>"
                            >
                                <?= htmlspecialchars($row['status']) ?>
                            </span>
                        </td>

                        <td>

                            <?php if ($row['status'] === 'confirmed'): ?>

                                <form
                                    method="POST"
                                    class="cb-schedule-action-form"
                                >

                                    <input
                                        type="hidden"
                                        name="csrf_token"
                                        value="<?= $csrf ?>"
                                    >

                                    <input
                                        type="hidden"
                                        name="booking_id"
                                        value="<?= $row['booking_id'] ?>"
                                    >

                                    <button
                                        type="submit"
                                        name="action"
                                        value="complete"
                                        class="btn btn-primary btn-sm cb-schedule-complete-button"
                                    >
                                        Complete
                                    </button>

                                    <button
                                        type="submit"
                                        name="action"
                                        value="cancel"
                                        class="btn btn-secondary btn-sm cb-schedule-cancel-button"
                                    >
                                        Cancel
                                    </button>

                                </form>

                            <?php else: ?>

                                -

                            <?php endif; ?>

                        </td>

                    </tr>

                <?php endwhile; ?>

            <?php endif; ?>

        </tbody>

    </table>

</div>

<script src="js/booking_status_filters.js?v=1" defer></script>

<!-- External confirmation script -->
<script src="js/schedule_confirmation.js?v=1" defer></script>

<?php require_once 'footer.php'; ?>
