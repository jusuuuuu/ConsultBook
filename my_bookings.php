<?php
require_once __DIR__ . '/php/session.php';

// Only authenticated students can access this page
if (!isset($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

if (($_SESSION['role'] ?? null) !== 'student') {
    header('Location: dashboard.php');
    exit;
}

// Load the shared header after authorization
require_once __DIR__ . '/header.php';

if ($_SESSION['role'] !== 'student') {
    header('Location: dashboard.php');
    exit;
}

$student_id = $_SESSION['user_id'];
$message = '';
$messageType = '';

// ==========================================
// Handle Booking Cancellation
// ==========================================

if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    isset($_POST['cancel_booking_id'])
) {
    // CSRF protection
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity(
            $conn,
            'CSRF_REJECTED',
            $current_username,
            $student_id,
            'Invalid cancellation CSRF token.'
        );

        http_response_code(403);
        exit('CSRF Error');
    }

    $booking_id = (int) $_POST['cancel_booking_id'];

    // Verify booking ownership and status
    $check = $conn->prepare(
        "SELECT availability_id
         FROM bookings
         WHERE booking_id = ?
         AND student_id = ?
         AND status = 'confirmed'"
    );

    $check->bind_param(
        "ii",
        $booking_id,
        $student_id
    );

    $check->execute();

    $res = $check->get_result()->fetch_assoc();
    $check->close();

    if ($res) {
        $availability_id = $res['availability_id'];

        // Mark booking as cancelled
        $stmt = $conn->prepare(
            "UPDATE bookings
             SET status = 'cancelled'
             WHERE booking_id = ?"
        );

        $stmt->bind_param("i", $booking_id);
        $stmt->execute();
        $stmt->close();

        // Free the availability slot
        $update = $conn->prepare(
            "UPDATE availability
             SET is_booked = 0
             WHERE availability_id = ?"
        );

        $update->bind_param(
            "i",
            $availability_id
        );

        $update->execute();
        $update->close();

        $message = "Booking cancelled successfully.";
        $messageType = "success";

    } else {
        $message = "Invalid booking or you do not have permission to cancel it.";
        $messageType = "error";
    }
}

// ==========================================
// Retrieve Student Bookings
// ==========================================

$query = "
    SELECT
        b.booking_id,
        b.topic,
        b.status,
        a.available_date,
        a.start_time,
        a.end_time,
        u.first_name,
        u.last_name
    FROM bookings b
    JOIN availability a
        ON b.availability_id = a.availability_id
    JOIN users u
        ON b.instructor_id = u.id
    WHERE b.student_id = ?
    ORDER BY
        a.available_date DESC,
        a.start_time DESC
";

$stmt = $conn->prepare($query);
$stmt->bind_param("i", $student_id);
$stmt->execute();

$result = $stmt->get_result();
?>

<h1>My Bookings</h1>

<p class="muted">
    Manage your consultation appointments.
</p>

<?php if (isset($_GET['booked']) && $_GET['booked'] == 1): ?>

    <div class="form-feedback success cb-booking-feedback">
        Consultation booked successfully!
    </div>

<?php endif; ?>

<?php if ($message): ?>

    <div
        class="form-feedback
        <?= htmlspecialchars($messageType, ENT_QUOTES, 'UTF-8') ?>
        cb-booking-feedback"
    >
        <?= htmlspecialchars(
            $message,
            ENT_QUOTES,
            'UTF-8'
        ) ?>
    </div>

<?php endif; ?>

<div class="cb-filter-tabs" data-cb-filter-tabs data-cb-target="cb-bookings-table" hidden aria-label="Filter consultations by status">
    <button type="button" class="cb-filter-tab" data-cb-filter="all" aria-pressed="true">All <span class="cb-filter-count" data-cb-count="all">0</span></button>
    <button type="button" class="cb-filter-tab" data-cb-filter="upcoming" aria-pressed="false">Upcoming <span class="cb-filter-count" data-cb-count="upcoming">0</span></button>
    <button type="button" class="cb-filter-tab" data-cb-filter="completed" aria-pressed="false">Completed <span class="cb-filter-count" data-cb-count="completed">0</span></button>
    <button type="button" class="cb-filter-tab" data-cb-filter="cancelled" aria-pressed="false">Cancelled <span class="cb-filter-count" data-cb-count="cancelled">0</span></button>
</div>
<div class="card">

    <table id="cb-bookings-table" class="data-table">

        <thead>
            <tr>
                <th>Instructor</th>
                <th>Date</th>
                <th>Time</th>
                <th>Topic</th>
                <th>Status</th>
                <th>Action</th>
            </tr>
        </thead>

        <tbody>

            <?php if ($result->num_rows === 0): ?>

                <tr>
                    <td colspan="6" class="cb-bookings-empty">
                        You have no bookings yet.
                    </td>
                </tr>

            <?php else: ?>

                <?php while ($row = $result->fetch_assoc()): ?>

                    <tr
                        data-cb-status="<?= htmlspecialchars((string)$row['status'], ENT_QUOTES, 'UTF-8') ?>"
                        data-cb-start="<?= htmlspecialchars((string)$row['available_date'] . 'T' . (string)$row['start_time'], ENT_QUOTES, 'UTF-8') ?>"
                    >

                        <td>
                            <?= htmlspecialchars(
                                $row['first_name'] . ' ' . $row['last_name'],
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?>
                        </td>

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
                                $row['topic'],
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?>
                        </td>

                        <td>
                            <span
                                class="cb-booking-status"
                                data-status="<?= htmlspecialchars(
                                    $row['status'],
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>"
                            >
                                <?= htmlspecialchars(
                                    $row['status'],
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>
                            </span>
                        </td>

                        <td>

                            <?php if ($row['status'] === 'confirmed'): ?>

                                <form
                                    method="POST"
                                    class="cb-cancel-form"
                                >

                                    <input
                                        type="hidden"
                                        name="csrf_token"
                                        value="<?= generateCSRF() ?>"
                                    >

                                    <input
                                        type="hidden"
                                        name="cancel_booking_id"
                                        value="<?= (int) $row['booking_id'] ?>"
                                    >

                                    <button
                                        type="submit"
                                        class="btn btn-secondary btn-sm cb-cancel-button"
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

<!-- External booking confirmation JavaScript -->
<script
    src="js/bookings_confirmation.js?v=1"
    defer
></script>

<?php
$stmt->close();

require_once 'footer.php';
?>
