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

$message = '';
$csrf = generateCSRF();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity(
            $conn,
            'CSRF_REJECTED',
            $current_username,
            $current_user_id,
            'Invalid booking CSRF token.'
        );

        http_response_code(403);
        exit('CSRF Error');
    }

    $avail_id = filter_var(
        $_POST['availability_id'] ?? null,
        FILTER_VALIDATE_INT
    );

    $topic = trim((string)($_POST['topic'] ?? ''));

    if (!$avail_id || $avail_id <= 0 || $topic === '') {
        $message = "Please select a valid slot and enter a topic.";
    } else {
        try {
            // Begin an atomic booking transaction
            if (!$conn->begin_transaction()) {
                throw new RuntimeException("Transaction failed.");
            }

            // Reserve only an available future slot
            $reserve = $conn->prepare("
                UPDATE availability
                SET is_booked = 1
                WHERE availability_id = ?
                  AND is_booked = 0
                  AND TIMESTAMP(available_date, start_time) > NOW()
            ");

            $reserve->bind_param("i", $avail_id);

            if (!$reserve->execute()) {
                throw new RuntimeException("Reservation failed.");
            }

            $reserved = ($reserve->affected_rows === 1);
            $reserve->close();

            if (!$reserved) {
                throw new RuntimeException("Slot unavailable.");
            }

            // Retrieve the actual instructor from the database
            $lookup = $conn->prepare("
                SELECT instructor_id
                FROM availability
                WHERE availability_id = ?
            ");

            $lookup->bind_param("i", $avail_id);
            $lookup->execute();

            $slot = $lookup->get_result()->fetch_assoc();
            $lookup->close();

            if (!$slot) {
                throw new RuntimeException("Instructor not found.");
            }

            $inst_id = (int)$slot['instructor_id'];

            // Create the booking
            $stmt = $conn->prepare("
                INSERT INTO bookings
                    (student_id, instructor_id, availability_id, topic)
                VALUES (?, ?, ?, ?)
            ");

            $stmt->bind_param(
                "iiis",
                $current_user_id,
                $inst_id,
                $avail_id,
                $topic
            );

            if (!$stmt->execute()) {
                throw new RuntimeException("Booking insert failed.");
            }

            $stmt->close();

            // Save both changes together
            if (!$conn->commit()) {
                throw new RuntimeException("Commit failed.");
            }

            $message = "Booked successfully!";

        } catch (Throwable $e) {
            $conn->rollback();

            error_log(
                "Consultation booking error: " . $e->getMessage()
            );

            $message = "Booking could not be completed. The slot may no longer be available. Please try another slot.";
        }
    }
}

$query = "
    SELECT a.*, u.first_name, u.last_name
    FROM availability a
    JOIN users u ON a.instructor_id = u.id
    WHERE a.is_booked = 0
      AND TIMESTAMP(a.available_date, a.start_time) > NOW()
    ORDER BY a.available_date, a.start_time
";

$slots_stmt = $conn->prepare($query);
$slots_stmt->execute();
$slots = $slots_stmt->get_result();
?>

<div class="cb-slot-toolbar">
  <span class="cb-eyebrow">Step 1 · Choose a slot</span>
  <h1>Book a Consultation</h1>
  <p>Pick an open slot, enter your topic, and confirm your consultation.</p>
</div>

<?php if ($message): ?>
  <div class="form-feedback cb-book-consultation-feedback" role="status">
    <?= htmlspecialchars((string)$message, ENT_QUOTES, 'UTF-8') ?>
  </div>
<?php endif; ?>

<?php if ($slots->num_rows === 0): ?>
  <div class="card"><p>No consultation slots are available right now. Check back later.</p></div>
<?php else: ?>
  <div class="cb-slot-grid">
    <?php while ($row = $slots->fetch_assoc()): ?>
      <article class="cb-slot-card">
        <div class="cb-slot-time">
          <div class="cb-slot-date" aria-hidden="true">
            <small><?= htmlspecialchars(strtoupper(date('M', strtotime($row['available_date']))), ENT_QUOTES, 'UTF-8') ?></small>
            <strong><?= htmlspecialchars(date('j', strtotime($row['available_date'])), ENT_QUOTES, 'UTF-8') ?></strong>
          </div>
          <div>
            <h2><?= htmlspecialchars(date('g:i A', strtotime($row['start_time'])) . ' – ' . date('g:i A', strtotime($row['end_time'])), ENT_QUOTES, 'UTF-8') ?></h2>
            <p><?= htmlspecialchars(date('l, j F Y', strtotime($row['available_date'])), ENT_QUOTES, 'UTF-8') ?></p>
          </div>
          <span class="cb-slot-open">Open</span>
        </div>
        <div class="cb-slot-instructor">◉ &nbsp; <?= htmlspecialchars($row['first_name'] . ' ' . $row['last_name'], ENT_QUOTES, 'UTF-8') ?> · Instructor</div>
        <form method="POST" class="cb-book-consultation-form">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
          <input type="hidden" name="availability_id" value="<?= (int)$row['availability_id'] ?>">
          <input type="text" name="topic" placeholder="What do you want to discuss?" aria-label="Consultation topic" required>
          <button type="submit" class="btn btn-primary btn-sm">Book</button>
        </form>
      </article>
    <?php endwhile; ?>
  </div>
<?php endif; ?>

<?php
$slots_stmt->close();

require_once 'footer.php';
?>
