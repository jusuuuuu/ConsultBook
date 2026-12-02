<?php
require_once __DIR__ . '/header.php';
require_once __DIR__ . '/php/validators.php';

$errors = [];
$success = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity($conn, 'CSRF_REJECTED', $current_username, $current_user_id, 'Invalid profile CSRF token.');
        http_response_code(403);
        exit('CSRF Error');
    }

    $fname = is_string($_POST['first_name'] ?? null) ? trim($_POST['first_name']) : '';
    $lname = is_string($_POST['last_name'] ?? null) ? trim($_POST['last_name']) : '';
    $contact = is_string($_POST['contact'] ?? null) ? trim($_POST['contact']) : '';

    foreach ([['First Name', $fname], ['Family Name', $lname]] as [$label, $value]) {
        $error = validateName($value, $label);
        if ($error) $errors[] = $error;
    }
    // Admin profiles do not collect or update contact numbers.
    if (!$is_admin && !preg_match('/^09\d{9}$/', $contact)) {
        $errors[] = 'Contact number must be 11 digits and start with 09.';
    }

    if (!$errors) {
        if ($is_admin) {
            $stmt = $conn->prepare('UPDATE users SET first_name = ?, last_name = ? WHERE id = ?');
            $stmt->bind_param('ssi', $fname, $lname, $current_user_id);
        } else {
            $encrypted_contact = encryptData($contact);
            $stmt = $conn->prepare('UPDATE users SET first_name = ?, last_name = ?, contact_number = ? WHERE id = ?');
            $stmt->bind_param('sssi', $fname, $lname, $encrypted_contact, $current_user_id);
        }
        if ($stmt->execute()) {
            $success = 'Profile updated successfully.';
            logActivity($conn, 'PROFILE_UPDATED', $current_username, $current_user_id, 'Updated personal info.');
        } else {
            $errors[] = 'Unable to update your profile. Please try again.';
        }
        $stmt->close();
    }
}

$stmt = $conn->prepare('SELECT first_name, last_name, contact_number, username, email, preferred_consultation_mode FROM users WHERE id = ?');
$stmt->bind_param('i', $current_user_id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$user) {
    http_response_code(404);
    exit('Account not found.');
}
$decrypted_contact = $is_admin ? '' : (string)decryptData($user['contact_number'] ?? '');
$csrf = generateCSRF();
$escape = static fn($value): string => htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
?>

<h1>My Profile</h1>
<p class="muted">Manage your details and keep your account secure.</p>

<?php if ($success): ?>
    <div class="form-feedback success cb-profile-feedback" role="status"><?= $escape($success) ?></div>
<?php endif; ?>
<?php if ($errors): ?>
    <div class="form-feedback error cb-profile-feedback" role="alert">
        <?php foreach ($errors as $error): ?><div><?= $escape($error) ?></div><?php endforeach; ?>
    </div>
<?php endif; ?>

<div class="cb-profile-layout">
    <aside class="cb-profile-identity" aria-label="Account summary">
        <span class="cb-profile-avatar" aria-hidden="true"><?= $escape(strtoupper(substr($user['first_name'] ?? '', 0, 1) . substr($user['last_name'] ?? '', 0, 1))) ?></span>
        <h2><?= $escape(trim(($user['first_name'] ?? '') . ' ' . ($user['last_name'] ?? ''))) ?></h2>
        <span class="cb-profile-role"><?= $is_admin ? 'Administrator' : $escape(ucfirst((string)$current_role)) ?></span>
        <div class="cb-profile-meta">
            <div><span>Username</span><strong><?= $escape($user['username']) ?></strong></div>
            <div><span>Email</span><strong><?= $escape($user['email']) ?></strong></div>
            <?php if (!$is_admin && $current_role === 'student'): ?>
                <div><span>Mode</span><strong><?= $escape($user['preferred_consultation_mode'] ?? 'Not set') ?></strong></div>
            <?php endif; ?>
        </div>
        <a class="btn cb-profile-security-link" href="account_password.php">Change password <span aria-hidden="true">↗</span></a>
    </aside>

    <section class="card cb-profile-card" aria-label="Personal information">
        <div class="cb-card-title-row">
            <div><span class="cb-section-eyebrow">ACCOUNT DETAILS</span><h2>Personal information</h2></div>
            <span class="cb-account-label">Private</span>
        </div>
        <p class="muted">Update your name<?= $is_admin ? '' : ' and contact number' ?>. Your login details remain private.</p>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="<?= $escape($csrf) ?>">
            <div class="form-row">
                <div class="form-group">
                    <label for="profile-first-name">First Name</label>
                    <input id="profile-first-name" type="text" name="first_name" value="<?= $escape($user['first_name']) ?>" maxlength="50" autocomplete="given-name" required placeholder="Enter your first name">
                </div>
                <div class="form-group">
                    <label for="profile-last-name">Last Name</label>
                    <input id="profile-last-name" type="text" name="last_name" value="<?= $escape($user['last_name']) ?>" maxlength="50" autocomplete="family-name" required placeholder="Enter your family name">
                </div>
            </div>
            <?php if (!$is_admin): ?>
                <div class="form-group">
                    <label for="profile-contact">Contact Number</label>
                    <input id="profile-contact" type="tel" name="contact" value="<?= $escape($decrypted_contact) ?>" pattern="09[0-9]{9}" minlength="11" maxlength="11" inputmode="numeric" autocomplete="tel" required placeholder="09xxxxxxxxx">
                </div>
            <?php endif; ?>
            <div class="cb-profile-actions">
                <button type="submit" class="btn btn-primary">Save Changes</button>
                <a class="btn btn-secondary" href="account_password.php">Change Password</a>
            </div>
        </form>
    </section>
</div>

<?php require_once __DIR__ . '/footer.php'; ?>
