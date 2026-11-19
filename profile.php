<?php
require_once 'header.php';

$errors = [];
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity($conn, 'CSRF_REJECTED', $current_username, $current_user_id, 'Invalid profile CSRF token.');
        http_response_code(403);
        exit('CSRF Error');
    }

    $fname = trim($_POST['first_name'] ?? '');
    $lname = trim($_POST['last_name'] ?? '');
    $contact = trim($_POST['contact'] ?? '');
    $reason = trim($_POST['reason'] ?? '');

    // Validate Name
    require_once 'php/validators.php';
    $nameErr = validateName($fname, 'First Name');
    if ($nameErr) $errors[] = $nameErr;
    $nameErr = validateName($lname, 'Family Name');
    if ($nameErr) $errors[] = $nameErr;

    // Validate Contact (Encrypted)
    if (!preg_match("/^09\d{9}$/", $contact)) {
        $errors[] = "Contact number must be 11 digits and start with 09.";
    }

    if (empty($errors)) {
        $encrypted_contact = encryptData($contact);
        $stmt = $conn->prepare("UPDATE users SET first_name = ?, last_name = ?, contact_number = ?, consultation_reason = ? WHERE id = ?");
        $stmt->bind_param("ssssi", $fname, $lname, $encrypted_contact, $reason, $current_user_id);

        if ($stmt->execute()) {
            $success = "Profile updated successfully.";
            logActivity($conn, 'PROFILE_UPDATED', $current_username, $current_user_id, "Updated personal info.");
        } else {
            $errors[] = "Database error.";
        }
        $stmt->close();
    }
}

// Fetch current data
$stmt = $conn->prepare("SELECT first_name, last_name, contact_number, consultation_reason, username, email, preferred_consultation_mode FROM users WHERE id = ?");
$stmt->bind_param("i", $current_user_id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

// Decrypt contact for display
$decrypted_contact = decryptData($user['contact_number']);
$csrf = generateCSRF();
?>

<h1>My Profile</h1>
<p class="muted">Update your personal information.</p>

<?php if ($success): ?>
    <div class="form-feedback success cb-profile-feedback">
        <?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?>
    </div>
<?php endif; ?>

<?php if (!empty($errors)): ?>
    <div class="form-feedback error cb-profile-feedback">
        <?php foreach ($errors as $error): ?>
            <div>
                <?= htmlspecialchars((string)$error, ENT_QUOTES, 'UTF-8') ?>
            </div>
        <?php endforeach; ?>
    </div>
<?php endif; ?>

<div class="cb-profile-layout">
  <aside class="cb-profile-identity" aria-label="Account summary">
    <span class="cb-profile-avatar" aria-hidden="true"><?= htmlspecialchars(strtoupper(substr((string)($user['first_name'] ?? '') , 0, 1) . substr((string)($user['last_name'] ?? ''), 0, 1)), ENT_QUOTES, 'UTF-8') ?></span>
    <h2><?= htmlspecialchars(trim(($user['first_name'] ?? '') . ' ' . ($user['last_name'] ?? '')), ENT_QUOTES, 'UTF-8') ?></h2>
    <span class="cb-profile-role"><?= $is_admin ? 'Administrator' : htmlspecialchars(ucfirst((string)$current_role), ENT_QUOTES, 'UTF-8') ?></span>
    <div class="cb-profile-meta">
      <div><span>Username</span><strong><?= htmlspecialchars((string)($user['username'] ?? ''), ENT_QUOTES, 'UTF-8') ?></strong></div>
      <div><span>Email</span><strong><?= htmlspecialchars((string)($user['email'] ?? ''), ENT_QUOTES, 'UTF-8') ?></strong></div>
      <div><span>Mode</span><strong><?= htmlspecialchars((string)($user['preferred_consultation_mode'] ?? 'Not set'), ENT_QUOTES, 'UTF-8') ?></strong></div>
    </div>
  </aside>
  <div class="card cb-profile-card">
    <form method="POST">
        <input type="hidden" name="csrf_token" value="<?= $csrf ?>">

        <div class="form-row">
            <div class="form-group">
                <label>First Name</label>
                <input
                    type="text"
                    name="first_name"
                    value="<?= htmlspecialchars($user['first_name']) ?>"
                    required
                >
            </div>

            <div class="form-group">
                <label>Last Name</label>
                <input
                    type="text"
                    name="last_name"
                    value="<?= htmlspecialchars($user['last_name']) ?>"
                    required
                >
            </div>
        </div>

        <div class="form-group">
            <label>Contact Number (Decrypted)</label>
            <input
                type="text"
                name="contact"
                value="<?= htmlspecialchars($decrypted_contact) ?>"
                required
            >
        </div>

        <div class="form-group">
            <label>Default Consultation Reason</label>
            <input
                type="text"
                name="reason"
                value="<?= htmlspecialchars($user['consultation_reason'] ?? '') ?>"
            >
        </div>

        <button type="submit" class="btn btn-primary">
            Save Changes
        </button>
    </form>
</div>

</div><!-- cb-profile-layout -->

<?php require_once 'footer.php'; ?>
