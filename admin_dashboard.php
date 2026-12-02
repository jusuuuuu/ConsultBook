<?php
/**
 * ConsultBook - admin-only, read-only monitoring dashboard.
 * All data is loaded from the separately protected JSON endpoint.
 */
require_once __DIR__ . '/php/session.php';

if (empty($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

if ((string)($_SESSION['is_admin'] ?? '0') !== '1') {
    require_once __DIR__ . '/php/db.php';
    require_once __DIR__ . '/php/functions.php';
    $deniedDB = getDB();
    logActivity(
        $deniedDB,
        'ADMIN_ACCESS_DENIED',
        $_SESSION['username'] ?? null,
        $_SESSION['user_id'] ?? null,
        'Attempted to open security monitoring dashboard.'
    );
    $deniedDB->close();
    http_response_code(403);
    exit('Access denied. You do not have permission to view this page.');
}

// This shared file checks idle timeout and prints the existing application header.
require_once __DIR__ . '/header.php';

// An actual page visit is logged; background JSON refreshes are not page visits.
logActivity(
    $conn,
    'ADMIN_VIEWED_DASHBOARD',
    $current_username,
    $current_user_id,
    'Opened security monitoring dashboard.'
);
?>
<link rel="stylesheet" href="css/admin_security.css?v=1">

<section class="cb-monitor" aria-label="Security Monitoring Dashboard">
  <div class="cb-monitor-head">
    <div>
      <h1>Security Monitoring Dashboard</h1>
      <p>Admin only. Read-only activity logs and alerts. Philippine time (PHT).</p>
    </div>
    <div class="cb-monitor-refresh">
      Refresh in <span id="cb-countdown">60</span>s
      <button class="btn btn-secondary btn-sm" id="cb-refresh-now" type="button">Refresh now</button>
    </div>
  </div>

  <p id="cb-monitor-status" class="cb-monitor-status" role="status">Loading security data...</p>

  <section aria-label="Today's summary">
    <h2>Today's Security Summary</h2>
    <div class="cb-stat-grid">
      <div class="cb-stat"><strong data-stat="login_success">—</strong><span>Successful logins</span></div>
      <div class="cb-stat"><strong data-stat="login_failed">—</strong><span>Failed logins</span></div>
      <div class="cb-stat"><strong data-stat="locked_accounts">—</strong><span>Accounts locked now</span></div>
      <div class="cb-stat"><strong data-stat="blocked_ips">—</strong><span>IPs blocked now</span></div>
      <div class="cb-stat"><strong data-stat="otp_sent">—</strong><span>OTPs sent</span></div>
      <div class="cb-stat"><strong data-stat="otp_failed">—</strong><span>OTPs failed</span></div>
      <div class="cb-stat"><strong data-stat="emails_sent">—</strong><span>Alert emails sent</span></div>
    </div>
    <p class="cb-monitor-note">Alert emails count actual <code>ALERT_EMAIL_SENT</code> events only. Local notification tests do not count as sent emails.</p>
  </section>

  <section class="cb-panel" aria-label="Failed logins per hour">
    <h2>Failed Logins per Hour — Last 24 Hours</h2>
    <div id="cb-hourly-chart" class="cb-hourly" role="img" aria-label="Failed login attempts per hour for the past 24 hours"></div>
  </section>

  <div class="cb-monitor-columns">
    <section class="cb-panel">
      <h2>Top Five IP Addresses — Last 24 Hours</h2>
      <div class="cb-table-scroller">
        <table class="cb-monitor-table"><thead><tr><th>IP address</th><th>Failures</th><th>Blocked?</th></tr></thead>
          <tbody id="cb-top-ips"><tr><td colspan="3">Loading...</td></tr></tbody>
        </table>
      </div>
    </section>

    <section class="cb-panel">
      <h2>Monitoring Flags</h2>
      <div class="cb-table-scroller">
        <table class="cb-monitor-table"><thead><tr><th>Pattern</th><th>Target</th><th>Details / time</th></tr></thead>
          <tbody id="cb-security-flags"><tr><td colspan="3">Loading...</td></tr></tbody>
        </table>
      </div>
    </section>
  </div>

  <section class="cb-panel">
    <h2>Recent Events — Latest 50</h2>
    <form id="cb-monitor-filters" class="cb-monitor-filters">
      <label>From date<input name="date_from" type="date" placeholder="Choose start date"></label>
      <label>To date<input name="date_to" type="date" placeholder="Choose end date"></label>
      <label>Event type<input name="event_type" type="text" maxlength="50" placeholder="e.g. LOGIN_FAILED"></label>
      <label>Username<input name="username" type="text" maxlength="100" placeholder="Search username"></label>
      <label>IP address<input name="ip" type="text" maxlength="45" placeholder="Exact IP"></label>
      <button class="btn btn-primary btn-sm" type="submit">Apply filters</button>
      <button class="btn btn-secondary btn-sm" id="cb-reset-filters" type="button">Clear</button>
    </form>
    <div class="cb-table-scroller">
      <table class="cb-monitor-table cb-logs-table">
        <thead><tr><th>Date/time (PHT)</th><th>Event</th><th>Username typed</th><th>IP</th><th>Browser</th><th>Details</th></tr></thead>
        <tbody id="cb-recent-events"><tr><td colspan="6">Loading...</td></tr></tbody>
      </table>
    </div>
  </section>
</section>

<script src="js/admin_security.js?v=1" defer></script>
<?php require_once __DIR__ . '/footer.php'; ?>
