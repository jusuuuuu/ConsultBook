<?php
require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/registration_password_policy.php';
require_once __DIR__ . '/php/registration_field_errors.php';

require_once 'php/db.php';
require_once 'php/functions.php';
require_once 'php/validators.php';

$conn = getDB();
$errors = [];
$success = '';
$passwordError = '';
$repasswordError = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    
    // Protection 3: CSRF Check
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity($conn, 'CSRF_REJECTED', 'Registration Form');
        die("Security Error: Invalid CSRF token.");
    }

    // Protection 8: Honeypot Check
    if (!empty($_POST['website'])) {
        // Bot detected. Refuse silently.
        logActivity($conn, 'BOT_DETECTED', 'Honeypot');
        header('Location: login.php');
        exit;
    }

    // Protection: CAPTCHA Check
    $user_captcha = strtolower(trim($_POST['captcha'] ?? ''));
    if (!isset($_SESSION['captcha_answer']) || $user_captcha !== $_SESSION['captcha_answer']) {
        $errors[] = "CAPTCHA answer is incorrect.";
        logActivity($conn, 'CAPTCHA_FAILED', 'Registration');
    }
    unset($_SESSION['captcha_answer']); // Single use

    // Collect inputs
    $student_id = trim($_POST['student_id'] ?? '');
    $fname = trim($_POST['first_name'] ?? '');
    $mname = trim($_POST['middle_name'] ?? '');
    $lname = trim($_POST['last_name'] ?? '');
    
    // =========================================
    // NAME EXTENSION INPUT
    // =========================================

    // Dropdown selection
    $extChoice = is_string($_POST['name_ext'] ?? null)
        ? $_POST['name_ext']
        : '';

    // Custom Roman numeral
    // Do not automatically change its case.
    // The handout requires saving exactly what was typed.
    $extOther = is_string($_POST['name_ext_other'] ?? null)
        ? $_POST['name_ext_other']
        : '';

    // Final extension to store
    $ext = '';

    $bday = $_POST['birthdate'] ?? '';
    $email = strtolower(trim($_POST['email'] ?? ''));
    $username = trim($_POST['username'] ?? '');
    $pass = $_POST['password'] ?? '';
    $repass = $_POST['repassword'] ?? '';
    
    // System fields
    $department = $_POST['department'] ?? '';
    $contact = trim($_POST['contact'] ?? '');
    $reason = trim($_POST['reason'] ?? '');
    $mode = $_POST['mode'] ?? '';
    
    // =========================================
    // SECURITY QUESTIONS - PERSONALIZED SEED
    // =========================================

    // Question IDs are assigned by the server.
    // Users cannot substitute other questions.

    $q1_id = CB_AUTH_QUESTION_A; // Q5
    $q2_id = CB_AUTH_QUESTION_B; // Q8
    $q3_id = CB_AUTH_QUESTION_C; // Q2

    // Collect answers from registration form.

    $q1_ans = is_string($_POST['q1_ans'] ?? null)
        ? trim($_POST['q1_ans'])
        : '';

    $q2_ans = is_string($_POST['q2_ans'] ?? null)
        ? trim($_POST['q2_ans'])
        : '';

    $q3_ans = is_string($_POST['q3_ans'] ?? null)
        ? trim($_POST['q3_ans'])
        : '';

    // --- SERVER SIDE VALIDATION ---

    // 1. Core: Student ID (xxxx-xxxx)
    if (!preg_match("/^\d{4}-\d{4}$/", $student_id)) {
        $errors[] = "ID Number must follow the format xxxx-xxxx.";
    }

    // 2. Name Validations
    $nameErr = validateName($fname, 'First Name');
    if ($nameErr) $errors[] = $nameErr;
    
    if ($mname !== '') {
        $nameErr = validateName($mname, 'Middle Name');
        if ($nameErr) $errors[] = $nameErr;
    }
    
    $nameErr = validateName($lname, 'Family Name');
    if ($nameErr) $errors[] = $nameErr;

    // =========================================
    // NAME EXTENSION VALIDATION
    // =========================================

    // The extension is optional.
    //
    // Standard extensions:
    // Jr. and Sr.
    //
    // Custom "Other" extensions:
    // I, II, III, IV, IX, X.
    //
    // These are explicit exceptions to ordinary
    // name punctuation and capitalization rules.

    if ($extChoice === '') {

        // No extension
        $ext = '';

    } elseif (in_array(
        $extChoice,
        ['Jr.', 'Sr.'],
        true
    )) {

        $ext = $extChoice;

    } elseif ($extChoice === 'Other') {

        $allowedRomanNumerals = [
            'I',
            'II',
            'III',
            'IV',
            'IX',
            'X'
        ];

        if (!in_array(
            $extOther,
            $allowedRomanNumerals,
            true
        )) {

            $errors[] =
                'Name Extension must be I, II, III, IV, IX, or X.';

        } else {

            // Store exactly the entered Roman numeral.
            $ext = $extOther;
        }

    } else {

        // Reject modified or unauthorized dropdown values.
        $errors[] = 'Please choose a valid name extension.';
    }

    // 3. Birthdate & Age (Must be >= 18)
    $bdayObj = DateTime::createFromFormat('!Y-m-d', $bday);
    $dateErrors = DateTime::getLastErrors();

    $validDate = $bdayObj !== false
        && $bdayObj->format('Y-m-d') === $bday
        && ($dateErrors === false
            || ($dateErrors['warning_count'] === 0
                && $dateErrors['error_count'] === 0));

    if (!$validDate || $bdayObj > new DateTime('today')) {
        $errors[] = "Please enter a valid birthdate.";
    } else {
        $age = $bdayObj->diff(new DateTime('today'))->y;

        if ($age < 18) {
            $errors[] = "You must be at least 18 years old to register.";
        }
    }

    // 4. Email
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 100) {
        $errors[] = "Please enter a valid email address.";
    }

    // 5. Username - Personalized Seed Validation

    if (
        strlen($username) < CB_USERNAME_MIN_LENGTH ||
        strlen($username) > CB_USERNAME_MAX_LENGTH
    ) {
        $errors[] = sprintf(
            "Username must be between %d and %d characters.",
            CB_USERNAME_MIN_LENGTH,
            CB_USERNAME_MAX_LENGTH
        );

    } elseif (
        !preg_match('/^[a-zA-Z][a-zA-Z0-9]*$/D', $username)
    ) {
        $errors[] =
            "Username must start with a letter and contain only letters and numbers.";
    }

    // =========================================
    // 6. PASSWORD VALIDATION
    // =========================================

    $passwordResults = cbRegistrationPasswordErrors(
        $pass,
        $repass
    );

    $passwordError = $passwordResults['password'];
    $repasswordError = $passwordResults['repassword'];

    // Preserve the existing registration error collection.
    if ($passwordError !== '') {
        $errors[] = $passwordError;
    }

    if ($repasswordError !== '') {
        $errors[] = $repasswordError;
    }

    
    // =========================================
    // SYSTEM-SPECIFIC FIELD VALIDATION
    // =========================================

    // 1. Department
    // Reject any value that is not in the approved dropdown.
    if (!in_array($department, ['CBA', 'CEIT', 'CIT', 'CTE', 'CTHM'], true)) {
        $errors[] = "Please select a valid department.";
    }

    // 2. Contact Number
    // Must contain exactly 11 digits and start with 09.
    if (!preg_match('/^09\d{9}$/', $contact)) {
        $errors[] = "Contact number must be 11 digits and start with 09.";
    }

    // 3. Preferred Consultation Mode
    // Reject values outside the allowed options.
    if (!in_array($mode, ['Face-to-Face', 'Online'], true)) {
        $errors[] = "Please select a valid consultation mode.";
    }

    // 4. Default Consultation Reason
    // Optional, but limited to 100 characters when provided.
    if ($reason !== '' && strlen($reason) > 100) {
        $errors[] = "Default consultation reason must be 100 characters or fewer.";
    }


    // =========================================
    // 9. SECURITY ANSWER VALIDATION
    // =========================================

    // Rules:
    // - Required for all three questions
    // - Between 2 and 50 characters
    // - Letters and spaces only
    // - No double spaces

    $security_answers = [
        $q1_ans,
        $q2_ans,
        $q3_ans
    ];

    foreach ($security_answers as $index => $answer) {

        if (
            strlen($answer) < 2 ||
            strlen($answer) > 50 ||
            !preg_match(
                '/^[A-Za-z]+(?: [A-Za-z]+)*$/D',
                $answer
            )
        ) {

            $errors[] = 'Answer ' . ($index + 1)
                . ' must be 2-50 characters, '
                . 'using letters and single spaces only.';
        }
    }

    // 11. Privacy Consent
    if (!isset($_POST['privacy'])) {
        $errors[] = "You must agree to the Privacy Notice to register.";
    }
 
    // =========================================
    // CHECK FOR DUPLICATE ACCOUNT INFORMATION
    // =========================================

    if (empty($errors)) {

        $stmt = $conn->prepare(
            'SELECT student_id, email, username
            FROM users
            WHERE student_id = ?
                OR email = ?
                OR username = ?'
        );

        $stmt->bind_param(
            'sss',
            $student_id,
            $email,
            $username
        );

        $stmt->execute();

        $result = $stmt->get_result();

        $duplicateId = false;
        $duplicateEmail = false;
        $duplicateUsername = false;

        while ($existing = $result->fetch_assoc()) {

            if (
                (string)$existing['student_id'] === $student_id
            ) {
                $duplicateId = true;
            }

            if (
                strcasecmp(
                    (string)$existing['email'],
                    $email
                ) === 0
            ) {
                $duplicateEmail = true;
            }

            if (
                strcasecmp(
                    (string)$existing['username'],
                    $username
                ) === 0
            ) {
                $duplicateUsername = true;
            }
        }

        $stmt->close();

        if ($duplicateId) {
            $errors[] =
                'This ID Number is already registered.';
        }

        if ($duplicateEmail) {
            $errors[] =
                'This email is already registered.';
        }

        if ($duplicateUsername) {
            $errors[] =
                'This username is already taken.';
        }
    }

    if (empty($errors)) {
        // Hash Passwords & Answers (lowercased first)
        $hashed_pass = password_hash($pass, PASSWORD_DEFAULT);
        $hash_q1 = password_hash(strtolower($q1_ans), PASSWORD_DEFAULT);
        $hash_q2 = password_hash(strtolower($q2_ans), PASSWORD_DEFAULT);
        $hash_q3 = password_hash(strtolower($q3_ans), PASSWORD_DEFAULT);

        // Encrypt Contact Number
        $encrypted_contact = encryptData($contact);

        $consent_time = date('Y-m-d H:i:s');

        // Convert security question IDs to integers
        $q1_id = (int)$q1_id;
        $q2_id = (int)$q2_id;
        $q3_id = (int)$q3_id;

        $transactionStarted = false;

        try {
            // Start database transaction
            $conn->begin_transaction();
            $transactionStarted = true;

            // 1. Insert user account
            $insert = $conn->prepare("INSERT INTO users
                (student_id, first_name, middle_name, last_name, name_ext, birthdate, age,
                email, username, password_hash, department, preferred_consultation_mode,
                contact_number, consultation_reason,
                q1_id, q1_answer, q2_id, q2_answer, q3_id, q3_answer, consent_timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");

            if (!$insert) {
                throw new RuntimeException($conn->error);
            }

            $insert->bind_param(
                "ssssssisssssssisisiss",
                $student_id, $fname, $mname, $lname, $ext, $bday, $age,
                $email, $username, $hashed_pass, $department, $mode,
                $encrypted_contact, $reason,
                $q1_id, $hash_q1, $q2_id, $hash_q2, $q3_id, $hash_q3,
                $consent_time
            );

            if (!$insert->execute()) {
                throw new RuntimeException($insert->error);
            }

            $new_id = $insert->insert_id;
            $insert->close();

            // 2. Store initial password in history
            $hist = $conn->prepare(
                "INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)"
            );

            if (!$hist) {
                throw new RuntimeException($conn->error);
            }

            $hist->bind_param("is", $new_id, $hashed_pass);

            if (!$hist->execute()) {
                throw new RuntimeException($hist->error);
            }

            $hist->close();

            // 3. Generate and store registration OTP
            $otp_code = str_pad(random_int(0, 999999), 6, '0', STR_PAD_LEFT);

            $otp_hash = password_hash(
                $otp_code,
                PASSWORD_DEFAULT
            );

            $expires_at = date(
                'Y-m-d H:i:s',
                time() + (CB_OTP_EXPIRY_MINUTES * 60)
            );

            $otp_stmt = $conn->prepare(
                "INSERT INTO otps (user_id, otp_hash, purpose, expires_at)
                VALUES (?, ?, 'register', ?)"
            );

            if (!$otp_stmt) {
                throw new RuntimeException($conn->error);
            }

            $otp_stmt->bind_param("iss", $new_id, $otp_hash, $expires_at);

            if (!$otp_stmt->execute()) {
                throw new RuntimeException($otp_stmt->error);
            }

            $otp_stmt->close();

            // Commit all database changes together
            $conn->commit();
            $transactionStarted = false;

            // Log registration after successful commit
            logActivity(
                $conn,
                'REGISTERED',
                $username,
                $new_id,
                "Registered new account. Pending verification."
            );

            // Send after commit, then record the actual delivery result.
            require_once 'php/mailer.php';
            $delivered = sendOTPEmail($email, $otp_code, 'register');
            logActivity(
                $conn,
                $delivered ? 'OTP_SENT' : 'OTP_SEND_FAILED',
                $username,
                $new_id,
                $delivered ? 'Registration OTP sent.' : 'Registration OTP delivery failed.'
            );

            // Preserve pending verification even if email is unavailable,
            // so the account can request another code after cooldown.
            $_SESSION['temp_reg_id'] = $new_id;
            $_SESSION['temp_reg_email'] = $email;

            header('Location: verify_registration.php' . ($delivered ? '' : '?delivery_failed=1'));
            exit;

        } catch (Throwable $e) {
            // Roll back all registration database changes
            if ($transactionStarted) {
                $conn->rollback();
            }

            error_log("Registration transaction failed: " . $e->getMessage());

            $errors[] = "Registration could not be completed. Please try again.";
        }
    }
}


// Organize server-side errors by field.
$cbFieldErrors = cbRegistrationGroupFieldErrors($errors);

// Keep only general errors in the top error summary.
// Field-specific errors appear below their inputs.
$cbGeneralErrors = [];

foreach ($errors as $errorMessage) {
    if (
        is_string($errorMessage)
        && cbRegistrationErrorField($errorMessage) === null
    ) {
        $cbGeneralErrors[] = $errorMessage;
    }
}


// Fetch CSRF token
$csrf = generateCSRF();

// Question Bank (From Handout Section 05)
$questions = [
    1 => "What was the name of your first pet?",
    2 => "Who was your best friend in elementary school?",
    3 => "Who was your favorite teacher in high school?",
    4 => "What is your mother's maiden first name?",
    5 => "What street did you live on in Grade 1?",
    6 => "What was the first song you learned by heart?",
    7 => "What was the name of your elementary school?",
    8 => "What dish did you cook for the first time?"
];
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Register | ConsultBook</title>
    <link rel="stylesheet" href="css/style.css">
    <link rel="stylesheet" href="css/registration_layout.css?v=4">
    <link rel="stylesheet" href="css/classic_footer.css?v=1">
    <link rel="stylesheet" href="css/redesign.css?v=2">
</head>
<body class="cb-redesign cb-public cb-page-register">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>

    <main class="page-container cb-register-main">
<aside class="cb-register-rail" aria-label="Registration steps">
      <div class="cb-brandline"><span class="cb-brand-mark" aria-hidden="true">CB</span>
        <div><strong>ConsultBook</strong><small>Student Consultation Booking System</small></div></div>
      <div>
        <p class="cb-sidebar-title">Create your account</p>
        <div class="cb-register-steps">
          <div class="cb-register-step"><span class="cb-register-step-num">1</span>Personal information</div>
          <div class="cb-register-step"><span class="cb-register-step-num">2</span>System information</div>
          <div class="cb-register-step"><span class="cb-register-step-num">3</span>Account credentials</div>
          <div class="cb-register-step"><span class="cb-register-step-num">4</span>Security questions</div>
          <div class="cb-register-step"><span class="cb-register-step-num">5</span>Verification</div>
        </div>
      </div>
      <p class="cb-register-rail-bottom">Already registered? <a href="login.php">Log in to ConsultBook</a>.</p>
    </aside>

        
        <!-- Form Side -->
        <section class="form-section cb-register-form-section">
            <div class="form-container wide cb-register-card">
                
                <div class="form-header">
                    <span class="cb-auth-eyebrow">New account</span>
          <h2>Create your ConsultBook account</h2>
                    <p>Please fill out all required fields accurately.</p>
                </div>

                <?php if (!empty($cbGeneralErrors)): ?>
                    <div class="form-feedback error cb-register-feedback">
                        <ul class="cb-register-error-list">
                            <?php foreach ($cbGeneralErrors as $error): ?>
                                <li>
                                    <?= htmlspecialchars(
                                        $error,
                                        ENT_QUOTES,
                                        'UTF-8'
                                    ) ?>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                <?php endif; ?>

                <form action="register.php" method="POST" id="regForm">
                    <!-- Protection 3: CSRF Token -->
                    <input type="hidden" name="csrf_token" value="<?= $csrf ?>">
                    
                    <!-- Protection 8: Honeypot (Hidden from humans) -->
                    <div class="cb-register-honeypot">
                        <label>Website</label>
                        <input type="text" name="website" tabindex="-1" autocomplete="off">
                    </div>

                    <h3 class="cb-register-heading-first">
                        1. Personal Information
                    </h3>                           
                    <div class="form-row">

                        <!-- ID Number -->
                        <div class="form-group">
                            <label for="student_id">ID Number<span class="cb-required" aria-hidden="true">*</span></label>

                            <input
                                type="text"
                                name="student_id"
                                id="student_id"
                                placeholder="xxxx-xxxx"
                                required
                                value="<?= htmlspecialchars(
                                    $_POST['student_id'] ?? '',
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>"
                            >

                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'student_id'); ?>
                        </div>

                        <!-- Birthdate -->
                        <div class="form-group">
                            <label for="birthdate">Birthdate<span class="cb-required" aria-hidden="true">*</span></label>

                            <input
                                type="date"
                                name="birthdate"
                                id="birthdate"
                                required
                                value="<?= htmlspecialchars(
                                    $_POST['birthdate'] ?? '',
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>"
                            >

                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'birthdate'); ?>
                        </div>

                        <!-- Automatically Calculated Age -->
                        <div class="form-group">
                            <label for="age">Age (Automatically Calculated)</label>

                            <input
                                type="text"
                                name="age"
                                id="age"
                                readonly
                                aria-describedby="age-feedback"
                                placeholder="Calculated from birthdate"
                            >

                            <small
                                id="age-feedback"
                                class="error-text"
                                role="status"
                                aria-live="polite"
                            ></small>
                        </div>

                    </div>

                    <div class="form-row">
                        <div class="form-group">
                            <label>First Name<span class="cb-required" aria-hidden="true">*</span></label>
                            <input type="text" name="first_name" id="first_name" required value="<?= htmlspecialchars($_POST['first_name'] ?? '') ?>">
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'first_name'); ?>
                        </div>
                        <div class="form-group">
                            <label>Middle Name <span class="cb-register-optional">(Optional)</span></label>
                            <input type="text" name="middle_name" value="<?= htmlspecialchars($_POST['middle_name'] ?? '') ?>">
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'middle_name'); ?>
                        </div>
                        <div class="form-group">
                            <label>Family Name<span class="cb-required" aria-hidden="true">*</span></label>
                            <input type="text" name="last_name" id="last_name" required value="<?= htmlspecialchars($_POST['last_name'] ?? '') ?>">
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'last_name'); ?>
                        </div> 
                        <div class="form-group">
                            <label for="name_ext">
                                Name Extension
                                <span class="cb-register-optional cb-register-optional-extension">
                                    (Optional)
                                </span>
                            </label>
                            <select
                                name="name_ext"
                                id="name_ext"
                            >
                                <option
                                    value=""
                                    <?= ($extChoice ?? '') === '' ? 'selected' : '' ?>
                                >
                                    None
                                </option>
                                <option
                                    value="Jr."
                                    <?= ($extChoice ?? '') === 'Jr.' ? 'selected' : '' ?>
                                >
                                    Jr.
                                </option>
                                <option
                                    value="Sr."
                                    <?= ($extChoice ?? '') === 'Sr.' ? 'selected' : '' ?>
                                >
                                    Sr.
                                </option>
                                <option
                                    value="Other"
                                    <?= ($extChoice ?? '') === 'Other' ? 'selected' : '' ?>
                                >
                                    Other
                                </option>
                            </select>
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'name_ext'); ?>
                        </div>
                        <div
                            class="form-group"
                            id="name_ext_other_group"
                        >
                            <label for="name_ext_other">
                                Other Name Extension
                            </label>
                            <input
                                type="text"
                                name="name_ext_other"
                                id="name_ext_other"
                                maxlength="3"
                                pattern="I|II|III|IV|IX|X"
                                placeholder="I, II, III, IV, IX, or X"
                                value="<?= htmlspecialchars(
                                    $extOther ?? '',
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>"
                            >
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'name_ext_other'); ?>
                            <small>
                                Enter an approved Roman numeral using
                                uppercase letters.
                            </small>
                        </div>
                    </div>

                    <h3 class="cb-register-heading">2. System Information</h3>

                    <div class="form-row">
                        <div class="form-group">
                            <label>Department<span class="cb-required" aria-hidden="true">*</span></label>
                            <select name="department" required>
                                <option value="">Select...</option>
                                <option value="CBA" <?= (($_POST['department'] ?? '') === 'CBA') ? 'selected' : '' ?>>
                                    College of Business and Accountancy
                                </option>
                                <option value="CEIT" <?= (($_POST['department'] ?? '') === 'CEIT') ? 'selected' : '' ?>>
                                    College of Engineering and Information Technology
                                </option>
                                <option value="CIT" <?= (($_POST['department'] ?? '') === 'CIT') ? 'selected' : '' ?>>
                                    College of Industrial Technology
                                </option>
                                <option value="CTE" <?= (($_POST['department'] ?? '') === 'CTE') ? 'selected' : '' ?>>
                                    College of Teacher Education
                                </option>
                                <option value="CTHM" <?= (($_POST['department'] ?? '') === 'CTHM') ? 'selected' : '' ?>>
                                    College of Tourism and Hospitality Management
                                </option>
                            </select>
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'department'); ?>
                        </div>
                        <div class="form-group">
                            <label>Contact Number<span class="cb-required" aria-hidden="true">* (Starts with 09)</span></label>
                            <input type="text" name="contact" placeholder="09xxxxxxxxx" required value="<?= htmlspecialchars($_POST['contact'] ?? '') ?>">
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'contact'); ?>
                        </div>
                        <div class="form-group">
                            <label>Preferred Consultation Mode<span class="cb-required" aria-hidden="true">*</span></label>
                            <select name="mode" required>
                                <option value="Face-to-Face">Face-to-Face</option>
                                <option value="Online">Online</option>
                            </select>
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'mode'); ?>
                        </div>
                    </div>

                    <div class="form-group">
                        <label>Default Consultation Reason <span class="cb-register-optional">(Optional)</span></label>
                        <input
                            type="text"
                            name="reason"
                            maxlength="100"
                            placeholder="e.g. Project consultation"
                            value="<?= htmlspecialchars($_POST['reason'] ?? '', ENT_QUOTES, 'UTF-8') ?>"
                        >
                        <?php cbRegistrationShowFieldError($cbFieldErrors, 'reason'); ?>
                    </div>

                    <h3 class="cb-register-heading">3. Account Credentials</h3>

                    <div class="form-row">
                        <div class="form-group">
                            <label>Email Address<span class="cb-required" aria-hidden="true">*</span></label>
                            <input type="email" name="email" id="email" required value="<?= htmlspecialchars($_POST['email'] ?? '') ?>">
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'email'); ?>
                        </div>
                        <div class="form-group">
                            <label for="username">
                                Username<span class="cb-required" aria-hidden="true">*</span> (<?= CB_USERNAME_MIN_LENGTH ?>-<?= CB_USERNAME_MAX_LENGTH ?> characters)
                            </label>

                            <input
                                type="text"
                                name="username"
                                id="username"
                                minlength="<?= CB_USERNAME_MIN_LENGTH ?>"
                                maxlength="<?= CB_USERNAME_MAX_LENGTH ?>"
                                pattern="[A-Za-z][A-Za-z0-9]*"
                                required
                                value="<?= htmlspecialchars(
                                    $_POST['username'] ?? '',
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>"
                            >
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'username'); ?>

                            <small
                                id="username-status"
                                role="status"
                                aria-live="polite"
                                aria-atomic="true"
                                class="cb-register-username-status"
                            ></small>
                        </div>
                    </div>
 
                    <div class="form-row">

                        <!-- Password -->
                        <div class="form-group">

                            <label for="password">
                                Password<span class="cb-required" aria-hidden="true">*</span>
                                (<?= CB_PASSWORD_MIN_LENGTH ?>-<?= CB_PASSWORD_MAX_LENGTH ?> characters)
                            </label>

                            <input
                                type="password"
                                name="password"
                                id="password"
                                minlength="<?= CB_PASSWORD_MIN_LENGTH ?>"
                                maxlength="<?= CB_PASSWORD_MAX_LENGTH ?>"
                                autocomplete="new-password"
                                aria-describedby="reg-strength-label reg-password-error"
                                aria-invalid="<?= $passwordError !== '' ? 'true' : 'false' ?>"
                                required
                            >

                            <div class="password-strength" aria-hidden="true">
                                <div
                                    class="strength-bar"
                                    id="strengthBar"
                                ></div>
                            </div>

                            <small
                                class="strength-text"
                                id="reg-strength-label"
                                role="status"
                            >
                                Strength: —
                            </small>

                            <small
                                class="error-text"
                                id="reg-password-error"
                                role="alert"
                                aria-live="polite"
                            ><?= htmlspecialchars(
                                $passwordError,
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?></small>

                        </div>

                        <!-- Password Confirmation -->
                        <div class="form-group">

                            <label for="repassword">
                                Re-enter Password<span class="cb-required" aria-hidden="true">*</span>
                            </label>

                            <input
                                type="password"
                                name="repassword"
                                id="repassword"
                                maxlength="<?= CB_PASSWORD_MAX_LENGTH ?>"
                                autocomplete="new-password"
                                aria-describedby="reg-repassword-error"
                                aria-invalid="<?= $repasswordError !== '' ? 'true' : 'false' ?>"
                                required
                            >

                            <small
                                class="error-text"
                                id="reg-repassword-error"
                                role="alert"
                                aria-live="polite"
                            ><?= htmlspecialchars(
                                $repasswordError,
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?></small>

                        </div>

                    </div>

                    <h3 class="cb-register-heading">4. Security Questions</h3>
                    <p class="cb-register-questions-hint">
                        Answers are case-insensitive and hashed.
                        Letters and spaces only.
                    </p>                    
                                   
                    <?php foreach ([
                        1 => CB_AUTH_QUESTION_A,
                        2 => CB_AUTH_QUESTION_B,
                        3 => CB_AUTH_QUESTION_C,
                    ] as $i => $questionId): ?>
                        <div class="form-row">
                            <!-- Security Question -->
                            <div class="form-group">
                                <label>
                                    Question <?= (int)$i ?><span class="cb-required">*</span>
                                </label>
                                <div class="cb-register-question-box">
                                    <?= htmlspecialchars(
                                        $questions[$questionId],
                                        ENT_QUOTES,
                                        'UTF-8'
                                    ) ?>
                                </div>
                            </div>
                            <!-- Security Answer -->
                            <div class="form-group">
                                <label for="q<?= (int)$i ?>_ans">
                                    Answer <?= (int)$i ?><span class="cb-required">*</span>
                                </label>
                                <input
                                    type="text"
                                    id="q<?= (int)$i ?>_ans"
                                    name="q<?= (int)$i ?>_ans"
                                    minlength="2"
                                    maxlength="50"
                                    pattern="[A-Za-z]+(?: [A-Za-z]+)*"
                                    autocomplete="off"
                                    required
                                >
                                <?php
                                cbRegistrationShowFieldError(
                                    $cbFieldErrors,
                                    'q' . $i . '_ans'
                                );
                                ?>
                            </div>
                        </div>
                    <?php endforeach; ?>

                    <h3 class="cb-register-heading">5. Verification</h3>
              
                    <div class="form-row cb-register-captcha-row">
                        <!-- CAPTCHA Image -->
                        <div class="form-group cb-register-captcha-image-group">
                            <label>
                                CAPTCHA<span class="cb-required">*</span>
                            </label>
                            <img
                                src="captcha.php"
                                alt="CAPTCHA"
                                id="registrationCaptcha"
                                class="cb-register-captcha-image"
                                title="Click to refresh"
                            >
                        </div>
                        <!-- CAPTCHA Input -->
                        <div class="form-group">
                            <label>
                                Enter the code shown<span class="cb-required">*</span>
                            </label>
                            <input
                                type="text"
                                name="captcha"
                                placeholder="Enter 5 characters"
                                required
                                class="cb-register-captcha-input"
                            >
                            <?php cbRegistrationShowFieldError($cbFieldErrors, 'captcha'); ?>
                        </div>
                    </div>         
                    <div class="checkbox-group cb-register-consent">

                        <input
                            type="checkbox"
                            id="privacy"
                            name="privacy"
                            required
                        >
                        <label for="privacy">
                            I have read the
                            <a
                                href="privacy.php"
                                target="_blank"
                                rel="noopener noreferrer"
                                class="cb-register-privacy-link"
                            >
                                Privacy Notice
                            </a>
                            and agree to the collection and processing
                            of my personal data in accordance with the
                            Data Privacy Act of 2012 (RA 10173).
                        </label>
                    </div>

                    <?php
                    cbRegistrationShowFieldError(
                        $cbFieldErrors,
                        'privacy'
                    );
                    ?>
                    <?php
                    cbRegistrationShowFieldError(
                        $cbFieldErrors,
                        'privacy'
                    );
                    ?>

                    <button type="submit" class="primary-button">Create Account</button>
                    
                    <p class="form-footer cb-register-login-footer">
                        Already have an account? <a href="login.php">Log in</a>
                    </p>

                </form>
            </div>
        </section>
    </main>

    <!-- Frontend Validation Script -->
    <script src="js/registration_form.js?v=2" defer></script>
    <script src="js/username_availability.js?v=1" defer></script>
    <script src="js/name_extension.js?v=1" defer></script>
    <script src="js/registration_password.js?v=1" defer></script>
    <script src="js/registration_age.js?v=1" defer></script>
    <?php cbRenderPublicFooter(); ?>
</body>
</html>