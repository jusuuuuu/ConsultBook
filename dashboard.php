<?php
require_once 'header.php';

$cbStats = ['booked' => 0, 'completed' => 0, 'cancelled' => 0, 'available' => 0];
$cbNextBooking = null;
try {
    if (!$is_admin) {
        $cbCol = $current_role === 'instructor' ? 'instructor_id' : 'student_id';
        // Column identifier comes only from this hard-coded two-option selection.
        $cbStatement = $conn->prepare(
            "SELECT COUNT(*) AS booked,
                    COALESCE(SUM(status = 'completed'), 0) AS completed,
                    COALESCE(SUM(status = 'cancelled'), 0) AS cancelled
             FROM bookings WHERE {$cbCol} = ?"
        );
        $cbStatement->bind_param('i', $current_user_id);
        $cbStatement->execute();
        $cbCounts = $cbStatement->get_result()->fetch_assoc() ?: [];
        $cbStatement->close();
        foreach (['booked', 'completed', 'cancelled'] as $cbKey) {
            $cbStats[$cbKey] = (int)($cbCounts[$cbKey] ?? 0);
        }
        if ($current_role === 'instructor') {
            $cbStatement = $conn->prepare(
                "SELECT COUNT(*) AS available FROM availability
                 WHERE instructor_id = ? AND is_booked = 0
                 AND TIMESTAMP(available_date, start_time) > NOW()"
            );
            $cbStatement->bind_param('i', $current_user_id);
        } else {
            $cbStatement = $conn->prepare(
                "SELECT COUNT(*) AS available FROM availability
                 WHERE is_booked = 0 AND TIMESTAMP(available_date, start_time) > NOW()"
            );
        }
        $cbStatement->execute();
        $cbStats['available'] = (int)($cbStatement->get_result()->fetch_assoc()['available'] ?? 0);
        $cbStatement->close();
    }
} catch (Throwable $cbStatsError) {
    // Dashboard counters are decorative read-only enhancements.
    // Do not let a statistics query interrupt access to the actual features.
    error_log('ConsultBook dashboard stats: ' . $cbStatsError->getMessage());
}

$cbRole = $is_admin ? 'admin' : $current_role;
$cbHeading = $cbRole === 'student' ? 'Student Dashboard' : ($cbRole === 'instructor' ? 'Instructor Dashboard' : 'Admin Dashboard');
$cbHeroTitle = $cbRole === 'student'
    ? 'Your consultations, all in one place.'
    : ($cbRole === 'instructor' ? 'Open slots ready for students to book.' : 'Keep your system safe and informed.');
$cbHeroDescription = $cbRole === 'student'
    ? 'Book a consultation, review your appointments, and stay connected with your instructors.'
    : ($cbRole === 'instructor' ? 'Add time slots so students can find a time that works, and manage bookings in your schedule.' : 'Review security events, failed sign-ins, verification activity, and monitoring flags.');
$cbPrimaryUrl = $cbRole === 'student' ? 'book_consultation.php' : ($cbRole === 'instructor' ? 'manage_availability.php' : 'admin_dashboard.php');
$cbPrimaryLabel = $cbRole === 'student' ? 'Book a consultation' : ($cbRole === 'instructor' ? 'Add a slot' : 'Open Security Monitor');
?>

<div class="cb-dashboard-heading">
    <span class="cb-eyebrow"><?= htmlspecialchars($cbHeading, ENT_QUOTES, 'UTF-8') ?></span>
    <h1>Welcome back, <?= htmlspecialchars($current_username, ENT_QUOTES, 'UTF-8') ?>.</h1>
    <p>Here's what's happening in your consultation workspace.</p>
</div>

<section class="cb-dash-hero" aria-label="ConsultBook overview">
    <div class="cb-dash-hero-content">
        <small><?= $cbRole === 'student' ? 'Your next steps' : ($cbRole === 'instructor' ? 'Your availability' : 'Security status') ?></small>
        <h2><?= htmlspecialchars($cbHeroTitle, ENT_QUOTES, 'UTF-8') ?></h2>
        <p><?= htmlspecialchars($cbHeroDescription, ENT_QUOTES, 'UTF-8') ?></p>
        <a href="<?= htmlspecialchars($cbPrimaryUrl, ENT_QUOTES, 'UTF-8') ?>" class="cb-cta"><?= htmlspecialchars($cbPrimaryLabel, ENT_QUOTES, 'UTF-8') ?></a>
    </div>
    <div class="cb-hero-orb" aria-hidden="true">
        <?php if ($is_admin): ?>
            <div><strong>✓</strong><span>Monitor</span></div>
        <?php else: ?>
            <div><strong><?= (int)$cbStats['available'] ?></strong><span>Open slots</span></div>
        <?php endif; ?>
    </div>
</section>

<?php if (!$is_admin): ?>
<div class="cb-stat-row" aria-label="Consultation statistics">
    <div class="cb-summary-stat"><span class="cb-stat-icon">◷</span><div><b><?= (int)$cbStats['booked'] ?></b><span>Total bookings</span></div></div>
    <div class="cb-summary-stat"><span class="cb-stat-icon">✓</span><div><b><?= (int)$cbStats['completed'] ?></b><span>Completed</span></div></div>
    <div class="cb-summary-stat"><span class="cb-stat-icon">×</span><div><b><?= (int)$cbStats['cancelled'] ?></b><span>Cancelled</span></div></div>
    <div class="cb-summary-stat"><span class="cb-stat-icon">▣</span><div><b><?= (int)$cbStats['available'] ?></b><span>Open slots</span></div></div>
</div>
<?php endif; ?>

<div class="dashboard-grid cb-dashboard-grid">
<?php if ($is_admin): ?>
    <section class="card cb-dashboard-security-card">
        <h2>Security Monitor</h2>
        <p>View activity logs, failed logins, security alerts, and blocked IP addresses.</p>
        <a href="admin_dashboard.php" class="btn btn-primary">Open Monitor</a>
    </section>
<?php elseif ($current_role === 'student'): ?>
    <section class="card">
        <h2>Book a Consultation</h2>
        <p>Find an available instructor appointment that works for you.</p>
        <a href="book_consultation.php" class="btn btn-primary">Book Now</a>
    </section>
    <section class="card">
        <h2>My Bookings</h2>
        <p>Review your consultation appointments and their status.</p>
        <a href="my_bookings.php" class="btn btn-secondary">View Bookings</a>
    </section>
<?php else: ?>
    <section class="card">
        <h2>My Availability</h2>
        <p>Add time slots for students to find and book.</p>
        <a href="manage_availability.php" class="btn btn-primary">Manage Slots</a>
    </section>
    <section class="card">
        <h2>My Schedule</h2>
        <p>View and manage confirmed student consultations.</p>
        <a href="my_schedule.php" class="btn btn-secondary">View Schedule</a>
    </section>
<?php endif; ?>
    <section class="card">
        <h2>My Profile</h2>
        <p>Review and update your personal information.</p>
        <a href="profile.php" class="btn btn-secondary">Edit Profile</a>
    </section>
</div>

<?php require_once 'footer.php'; ?>
