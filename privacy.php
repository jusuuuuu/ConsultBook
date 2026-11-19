<?php
/**
 * ConsultBook Privacy Notice
 * IT 107 - Section 4.3
 *
 * Public page. No login required.
 */
?>
<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>Privacy Notice | ConsultBook</title>

    <link rel="stylesheet" href="css/style.css">
    <link rel="stylesheet" href="css/privacy.css">
  <link rel="stylesheet" href="css/redesign.css?v=1">
</head>

<body class="privacy-page cb-redesign cb-page-privacy">

    <div class="privacy-site-name">
        ConsultBook
    </div>

    <header class="privacy-header">
        <div class="privacy-header-content">

            <nav aria-label="Privacy page navigation">
                <a href="register.php">Register</a>
                <a href="login.php">Log-in</a>
            </nav>

        </div>
    </header>

    <main class="privacy-wrapper">

        <article
            class="privacy-card"
            aria-labelledby="privacy-title"
        >

            <h1 id="privacy-title">
                Privacy Notice
            </h1>

            <p class="privacy-lead">
                Data Privacy Act of 2012
                (Republic Act No. 10173)
            </p>

            <p>
                This notice explains how ConsultBook,
                a student consultation booking system,
                uses and protects information entered
                during registration, consultation booking,
                and account security checks.
            </p>

            <h2>1. Information We Collect</h2>

            <p>
                When you register, we collect your ID Number,
                first and family names, optional middle name
                and name extension, birthdate and calculated
                age, department, account role, email address,
                username, contact number, preferred consultation
                mode, and any optional default consultation
                reason. We record when you consent to this notice.
            </p>

            <p>
                To keep accounts secure, we store password
                and security-question answer hashes,
                OTP verification records, and relevant
                account security data.
            </p>

            <p>
                We also record login and security events,
                including the date and time, username entered,
                IP address, browser information, and event details.
            </p>

            <p>
                When you use consultation features, we store
                the availability, booking information,
                and consultation details needed to
                manage appointments.
            </p>

            <h2>2. Why We Collect It</h2>

            <p>
                We use this information to register and verify
                accounts, identify students and instructors,
                schedule and manage consultations,
                communicate about account security,
                investigate suspected misuse, and demonstrate
                the required IT 107 project functionality.
            </p>

            <h2>3. How Information Is Protected</h2>

            <p>
                Passwords, security answers, and OTP verification
                values are stored as hashes rather than readable
                credentials.
            </p>

            <p>
                Contact numbers are encrypted using AES-256.
                Access to account and consultation functions
                is restricted by user role, and the security
                dashboard is restricted to authorized administrators.
            </p>

            <p>
                Only the appropriate account owner, authorized
                consultation participants, and authorized
                administrators should be able to access
                information required for their respective tasks.
            </p>

            <h2>4. How Long Information Is Kept</h2>

            <p>
                ConsultBook keeps records in its project database
                during development, testing, and academic evaluation.
            </p>

            <p>
                The current implementation has no automatic
                record-deletion schedule. Records remain until
                they are reviewed and removed by an authorized
                project administrator, subject to any approved
                institutional retention requirements.
            </p>

            <p>
                No unverified five-year retention period
                is claimed.
            </p>

            <h2>5. Privacy Questions and Requests</h2>

            <p>
                For requests to review, correct, or ask about
                removal of your information, contact the
                ConsultBook project administrator through the
                supervising course instructor or responsible
                academic department using the school's
                official communication channels.
            </p>

            <p>
                A specific privacy contact should be confirmed
                with the supervising institution before
                final deployment.
            </p>

            <div class="privacy-actions">

                <a
                    class="btn btn-primary"
                    href="register.php"
                >
                    Return to Registration
                </a>

            </div>

        </article>

    </main>

    <footer class="privacy-footer">

        <p>
            &copy; <?= (int)date('Y') ?>
            ConsultBook. All rights reserved.
        </p>

    </footer>

</body>
</html>
