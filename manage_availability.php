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

require_once __DIR__ . '/header.php';

$message = '';
$messageType = 'success';
$csrf = generateCSRF();

// Handle adding instructor availability
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity(
            $conn,
            'CSRF_REJECTED',
            $current_username,
            $current_user_id,
            'Invalid availability CSRF token.'
        );

        http_response_code(403);
        exit('CSRF Error');
    }

    $date = trim((string)($_POST['date'] ?? ''));
    $start = trim((string)($_POST['start_time'] ?? ''));
    $end = trim((string)($_POST['end_time'] ?? ''));

    // Validate actual calendar date
    $dateObject = DateTimeImmutable::createFromFormat(
        '!Y-m-d',
        $date
    );

    $validDate = (
        $dateObject !== false &&
        $dateObject->format('Y-m-d') === $date
    );

    // Validate 24-hour time format
    $validStart = (bool)preg_match(
        '/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/',
        $start
    );

    $validEnd = (bool)preg_match(
        '/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/',
        $end
    );

    if (!$validDate || !$validStart || !$validEnd) {

        $message = "Please enter a valid date and time.";
        $messageType = "error";

    } elseif ($end <= $start) {

        $message = "End time must be after start time.";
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

            // Lock instructor record to serialize
            // concurrent availability requests
            $lock = $conn->prepare("
                SELECT id
                FROM users
                WHERE id = ?
                FOR UPDATE
            ");

            $lock->bind_param(
                "i",
                $current_user_id
            );

            $lock->execute();

            $instructor = $lock
                ->get_result()
                ->fetch_assoc();

            $lock->close();

            if (!$instructor) {
                throw new RuntimeException(
                    "Instructor account not found."
                );
            }

            // Check that the slot is in the future
            // using the database server's time
            $futureCheck = $conn->prepare("
                SELECT
                    TIMESTAMP(?, ?) > NOW() AS is_future
            ");

            $futureCheck->bind_param(
                "ss",
                $date,
                $start
            );

            $futureCheck->execute();

            $future = $futureCheck
                ->get_result()
                ->fetch_assoc();

            $futureCheck->close();

            if (
                !$future ||
                (int)$future['is_future'] !== 1
            ) {
                throw new DomainException(
                    "You cannot add an availability slot in the past."
                );
            }

            // Prevent duplicate or overlapping slots
            // Adjacent slots remain allowed
            $check = $conn->prepare("
                SELECT availability_id
                FROM availability
                WHERE instructor_id = ?
                  AND available_date = ?
                  AND start_time < ?
                  AND end_time > ?
                LIMIT 1
            ");

            $check->bind_param(
                "isss",
                $current_user_id,
                $date,
                $end,
                $start
            );

            $check->execute();

            $overlap = $check
                ->get_result()
                ->fetch_assoc();

            $check->close();

            if ($overlap) {
                throw new DomainException(
                    "This time overlaps with an existing availability slot."
                );
            }

            // Insert availability slot
            $stmt = $conn->prepare("
                INSERT INTO availability (
                    instructor_id,
                    available_date,
                    start_time,
                    end_time
                )
                VALUES (?, ?, ?, ?)
            ");

            $stmt->bind_param(
                "isss",
                $current_user_id,
                $date,
                $start,
                $end
            );

            if (!$stmt->execute()) {
                throw new RuntimeException(
                    "Could not insert availability."
                );
            }

            $stmt->close();

            // Commit database changes
            if (!$conn->commit()) {
                throw new RuntimeException(
                    "Could not commit availability."
                );
            }

            $transaction_started = false;

            $message = "Availability slot added successfully!";
            $messageType = "success";

        } catch (Throwable $e) {

            if ($transaction_started) {
                try {
                    $conn->rollback();
                } catch (Throwable $rollbackError) {
                    error_log(
                        "Availability rollback error: " .
                        $rollbackError->getMessage()
                    );
                }
            }

            if ($e instanceof DomainException) {
                $message = $e->getMessage();
            } else {
                error_log(
                    "Availability creation error: " .
                    $e->getMessage()
                );

                $message = "Unable to add availability. Please try again.";
            }

            $messageType = "error";
        }
    }
}

// Retrieve instructor availability
$stmt = $conn->prepare("
    SELECT *
    FROM availability
    WHERE instructor_id = ?
    ORDER BY available_date ASC, start_time ASC
");

$stmt->bind_param(
    "i",
    $current_user_id
);

$stmt->execute();

$slots = $stmt->get_result();
?>

<h1>Manage Availability</h1>

<?php if ($message): ?>

    <div
        class="form-feedback <?= $messageType ?> cb-availability-feedback"
    >
        <?= htmlspecialchars(
            $message,
            ENT_QUOTES,
            'UTF-8'
        ) ?>
    </div>

<?php endif; ?>

<div class="card">

    <form
        method="POST"
        class="cb-availability-form"
    >

        <input
            type="hidden"
            name="csrf_token"
            value="<?= htmlspecialchars(
                $csrf,
                ENT_QUOTES,
                'UTF-8'
            ) ?>"
        >

        <div class="form-group cb-availability-field">

            <label>Date</label>

            <input
                type="date"
                name="date"
                required
            >

        </div>

        <div class="form-group cb-availability-field">

            <label>Start</label>

            <input
                type="time"
                name="start_time"
                required
            >

        </div>

        <div class="form-group cb-availability-field">

            <label>End</label>

            <input
                type="time"
                name="end_time"
                required
            >

        </div>

        <button
            type="submit"
            class="btn btn-primary"
        >
            Add Slot
        </button>

    </form>

</div>

<div class="card cb-availability-list">

    <table class="data-table">

        <tr>
            <th>Date</th>
            <th>Start</th>
            <th>End</th>
            <th>Status</th>
        </tr>

        <?php while ($row = $slots->fetch_assoc()): ?>

            <tr>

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
                </td>

                <td>
                    <?= date(
                        'h:i A',
                        strtotime($row['end_time'])
                    ) ?>
                </td>

                <td>
                    <span class="cb-slot-state" data-status="<?= $row['is_booked'] ? 'booked' : 'open' ?>"><?= $row['is_booked'] ? 'Booked' : 'Open' ?></span>
                </td>

            </tr>

        <?php endwhile; ?>

    </table>

</div>

<?php
$stmt->close();

require_once 'footer.php';
?>
