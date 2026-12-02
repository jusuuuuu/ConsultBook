<?php
require_once __DIR__ . '/php/session.php';

if (empty($_SESSION['user_id'])) {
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
$editingId = 0;
$formDate = '';
$formStart = '';
$formEnd = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity($conn, 'CSRF_REJECTED', $current_username, $current_user_id, 'Invalid availability CSRF token.');
        http_response_code(403);
        exit('CSRF Error');
    }

    $action = $_POST['action'] ?? 'add';
    $slotId = filter_var($_POST['slot_id'] ?? null, FILTER_VALIDATE_INT);
    $date = is_string($_POST['date'] ?? null) ? trim($_POST['date']) : '';
    $start = is_string($_POST['start_time'] ?? null) ? trim($_POST['start_time']) : '';
    $end = is_string($_POST['end_time'] ?? null) ? trim($_POST['end_time']) : '';
    $formDate = $date;
    $formStart = $start;
    $formEnd = $end;
    $editingId = ($action === 'edit' && $slotId !== false && $slotId > 0) ? (int)$slotId : 0;

    $dateObject = DateTimeImmutable::createFromFormat('!Y-m-d', $date);
    $validDate = ($dateObject !== false && $dateObject->format('Y-m-d') === $date);
    $validStart = (bool)preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/', $start);
    $validEnd = (bool)preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/', $end);

    if (!in_array($action, ['add', 'edit'], true) || ($action === 'edit' && !$editingId)) {
        $message = 'Invalid availability action.';
        $messageType = 'error';
    } elseif (!$validDate || !$validStart || !$validEnd) {
        $message = 'Please enter a valid date and time.';
        $messageType = 'error';
    } elseif ($end <= $start) {
        $message = 'End time must be after start time.';
        $messageType = 'error';
    } else {
        $transactionStarted = false;
        try {
            $conn->begin_transaction();
            $transactionStarted = true;

            // Serialize this instructor's add/edit actions, then lock the selected slot.
            $stmt = $conn->prepare('SELECT id FROM users WHERE id = ? FOR UPDATE');
            $stmt->bind_param('i', $current_user_id);
            $stmt->execute();
            $instructor = $stmt->get_result()->fetch_assoc();
            $stmt->close();
            if (!$instructor) throw new RuntimeException('Instructor account unavailable.');

            $existingSlot = null;
            if ($action === 'edit') {
                $stmt = $conn->prepare('SELECT availability_id, available_date, start_time, end_time, is_booked, TIMESTAMP(available_date, start_time) > NOW() AS is_future FROM availability WHERE availability_id = ? AND instructor_id = ? FOR UPDATE');
                $stmt->bind_param('ii', $editingId, $current_user_id);
                $stmt->execute();
                $existingSlot = $stmt->get_result()->fetch_assoc();
                $stmt->close();
                if (!$existingSlot) throw new DomainException('This availability slot does not belong to you or no longer exists.');
                if ((int)$existingSlot['is_booked'] !== 0) throw new DomainException('Booked slots cannot be edited.');
                if ((int)$existingSlot['is_future'] !== 1) throw new DomainException('Past slots cannot be edited.');
            }

            // Consistent with add-slot behavior, use the database server's time.
            $stmt = $conn->prepare('SELECT TIMESTAMP(?, ?) > NOW() AS is_future');
            $stmt->bind_param('ss', $date, $start);
            $stmt->execute();
            $future = $stmt->get_result()->fetch_assoc();
            $stmt->close();
            if (!$future || (int)$future['is_future'] !== 1) {
                throw new DomainException('Availability must start in the future.');
            }

            // Exclude the slot being edited; adjacent slots are still valid.
            $excludeId = $action === 'edit' ? $editingId : 0;
            $stmt = $conn->prepare('SELECT availability_id FROM availability WHERE instructor_id = ? AND available_date = ? AND start_time < ? AND end_time > ? AND availability_id <> ? LIMIT 1');
            $stmt->bind_param('isssi', $current_user_id, $date, $end, $start, $excludeId);
            $stmt->execute();
            $overlap = $stmt->get_result()->fetch_assoc();
            $stmt->close();
            if ($overlap) throw new DomainException('This time overlaps with an existing availability slot.');

            if ($action === 'edit') {
                $unchanged = $date === $existingSlot['available_date'] &&
                    $start === substr($existingSlot['start_time'], 0, 5) &&
                    $end === substr($existingSlot['end_time'], 0, 5);
                if (!$unchanged) {
                    $stmt = $conn->prepare('UPDATE availability SET available_date = ?, start_time = ?, end_time = ? WHERE availability_id = ? AND instructor_id = ? AND is_booked = 0 AND TIMESTAMP(available_date, start_time) > NOW()');
                    $stmt->bind_param('sssii', $date, $start, $end, $editingId, $current_user_id);
                    $stmt->execute();
                    $updated = $stmt->affected_rows;
                    $stmt->close();
                    if ($updated !== 1) throw new DomainException('This slot cannot be edited anymore.');
                }
                $message = $unchanged ? 'No changes to save.' : 'Availability slot updated successfully!';
            } else {
                $stmt = $conn->prepare('INSERT INTO availability (instructor_id, available_date, start_time, end_time) VALUES (?, ?, ?, ?)');
                $stmt->bind_param('isss', $current_user_id, $date, $start, $end);
                $stmt->execute();
                $stmt->close();
                $message = 'Availability slot added successfully!';
            }
            $conn->commit();
            $transactionStarted = false;
            $editingId = 0;
            $formDate = $formStart = $formEnd = '';
        } catch (Throwable $e) {
            if ($transactionStarted) {
                try { $conn->rollback(); } catch (Throwable $ignored) {}
            }
            $message = $e instanceof DomainException ? $e->getMessage() : 'Unable to save availability. Please try again.';
            $messageType = 'error';
            if (!($e instanceof DomainException)) error_log('Availability save failed: ' . $e->getMessage());
        }
    }
} elseif (isset($_GET['edit'])) {
    $requestedId = filter_var($_GET['edit'], FILTER_VALIDATE_INT);
    if ($requestedId !== false && $requestedId > 0) {
        $stmt = $conn->prepare('SELECT available_date, start_time, end_time, is_booked, TIMESTAMP(available_date, start_time) > NOW() AS is_future FROM availability WHERE availability_id = ? AND instructor_id = ?');
        $stmt->bind_param('ii', $requestedId, $current_user_id);
        $stmt->execute();
        $slot = $stmt->get_result()->fetch_assoc();
        $stmt->close();
        if ($slot && !$slot['is_booked'] && $slot['is_future']) {
            $editingId = (int)$requestedId;
            $formDate = $slot['available_date'];
            $formStart = substr($slot['start_time'], 0, 5);
            $formEnd = substr($slot['end_time'], 0, 5);
        } else {
            $message = 'Only your future, unbooked slots can be edited.';
            $messageType = 'error';
        }
    } else {
        $message = 'Invalid availability slot.';
        $messageType = 'error';
    }
}

$stmt = $conn->prepare('SELECT availability_id, available_date, start_time, end_time, is_booked, TIMESTAMP(available_date, start_time) > NOW() AS is_future FROM availability WHERE instructor_id = ? ORDER BY available_date ASC, start_time ASC');
$stmt->bind_param('i', $current_user_id);
$stmt->execute();
$slots = $stmt->get_result();
$escape = static fn($value): string => htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
?>

<div class="cb-availability-heading">
    <div><span class="cb-section-eyebrow">INSTRUCTOR WORKSPACE</span><h1>My Availability</h1><p class="muted">Plan your open consultation hours and adjust unbooked slots.</p></div>
</div>
<?php if ($message): ?><div class="form-feedback <?= $escape($messageType) ?> cb-availability-feedback" role="status"><?= $escape($message) ?></div><?php endif; ?>

<section class="card cb-availability-editor" aria-labelledby="cb-editor-title">
    <div class="cb-card-title-row">
        <div><span class="cb-section-eyebrow"><?= $editingId ? 'EDIT EXISTING SLOT' : 'CREATE A NEW SLOT' ?></span><h2 id="cb-editor-title"><?= $editingId ? 'Edit available time' : 'Add available time' ?></h2></div>
        <?php if ($editingId): ?><a href="manage_availability.php" class="btn btn-secondary">Cancel edit</a><?php endif; ?>
    </div>
    <form method="POST" class="cb-availability-form">
        <input type="hidden" name="csrf_token" value="<?= $escape($csrf) ?>">
        <input type="hidden" name="action" value="<?= $editingId ? 'edit' : 'add' ?>">
        <?php if ($editingId): ?><input type="hidden" name="slot_id" value="<?= (int)$editingId ?>"><?php endif; ?>
        <div class="form-group cb-availability-field"><label for="cb-available-date">Date</label><input id="cb-available-date" type="date" name="date" value="<?= $escape($formDate) ?>" required placeholder="Choose a date"></div>
        <div class="form-group cb-availability-field"><label for="cb-available-start">Start</label><input id="cb-available-start" type="time" name="start_time" value="<?= $escape($formStart) ?>" required placeholder="Choose a start time"></div>
        <div class="form-group cb-availability-field"><label for="cb-available-end">End</label><input id="cb-available-end" type="time" name="end_time" value="<?= $escape($formEnd) ?>" required placeholder="Choose an end time"></div>
        <button type="submit" class="btn btn-primary"><?= $editingId ? 'Save Changes' : 'Add Slot' ?> <span aria-hidden="true">→</span></button>
    </form>
    <p class="cb-availability-hint">Booked and past slots stay protected. New times cannot overlap another slot.</p>
</section>

<section class="card cb-availability-list" aria-label="Your availability slots">
    <div class="cb-card-title-row"><div><span class="cb-section-eyebrow">YOUR SCHEDULE</span><h2>Existing slots</h2></div><span class="cb-account-label">Managed by you</span></div>
    <div class="cb-availability-table-scroll">
    <table class="data-table cb-availability-table">
        <thead><tr><th>Date</th><th>Start</th><th>End</th><th>Status</th><th>Action</th></tr></thead>
        <tbody>
        <?php if ($slots->num_rows === 0): ?>
            <tr><td colspan="5">No slots yet. Add one using the form above.</td></tr>
        <?php else: ?>
            <?php while ($row = $slots->fetch_assoc()): ?>
                <?php $canEdit = (int)$row['is_booked'] === 0 && (int)$row['is_future'] === 1; ?>
                <tr>
                    <td><?= $escape(date('M j, Y', strtotime($row['available_date']))) ?></td>
                    <td><?= $escape(date('h:i A', strtotime($row['start_time']))) ?></td>
                    <td><?= $escape(date('h:i A', strtotime($row['end_time']))) ?></td>
                    <td><span class="cb-slot-state" data-status="<?= $row['is_booked'] ? 'booked' : 'open' ?>"><?= $row['is_booked'] ? 'Booked' : ((int)$row['is_future'] ? 'Open' : 'Past') ?></span></td>
                    <td>
                        <?php if ($canEdit): ?><a class="btn btn-secondary cb-slot-edit" href="manage_availability.php?edit=<?= (int)$row['availability_id'] ?>">Edit</a>
                        <?php else: ?><span class="cb-uneditable-slot"><?= $row['is_booked'] ? 'Booked' : 'Not editable' ?></span><?php endif; ?>
                    </td>
                </tr>
            <?php endwhile; ?>
        <?php endif; ?>
        </tbody>
    </table>
    </div>
</section>
<?php
$stmt->close();
require_once __DIR__ . '/footer.php';
?>
