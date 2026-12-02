    </main>

    <!-- ConsultBook Session Timeout Warning -->
    <div
        id="cb-idle-warning"
        class="cb-idle-overlay"
        hidden
        data-remaining-seconds="<?= (int) cbSessionRemainingSeconds($_SESSION, time()) ?>"
        data-warning-seconds="<?= (int) (CB_SESSION_DEMO_MODE ? CB_DEMO_WARNING_SECONDS : CB_IDLE_WARNING_SECONDS) ?>"
        data-demo-mode="<?= CB_SESSION_DEMO_MODE ? '1' : '0' ?>"
        data-csrf="<?= htmlspecialchars(
            generateCSRF(),
            ENT_QUOTES,
            'UTF-8'
        ) ?>"
    >

        <section
            class="cb-idle-dialog"
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="cb-idle-title"
            aria-describedby="cb-idle-description"
        >

            <h2 id="cb-idle-title">
                Your session is about to expire
            </h2>

            <p id="cb-idle-description">
                <?php if (CB_SESSION_DEMO_MODE): ?>
                    Demo mode: Activity does not extend your 10-second session. Select Stay signed in to renew it.
                <?php else: ?>
                    For your security, ConsultBook will sign you
                    out after fifteen minutes without activity.
                <?php endif; ?>
            </p>

            <p class="cb-idle-countdown">
                Time remaining:
                <strong id="cb-idle-countdown"><?= CB_SESSION_DEMO_MODE ? '0:05' : '1:00' ?></strong>
            </p>

            <div class="cb-idle-actions">

                <button
                    type="button"
                    id="cb-stay-signed-in"
                    class="btn btn-primary"
                >
                    Stay signed in
                </button>

                <a
                    href="logout.php"
                    class="btn btn-secondary"
                >
                    Log out now
                </a>

            </div>

            <p
                id="cb-idle-error"
                class="cb-idle-error"
                hidden
            ></p>

        </section>
    </div>

    <footer class="cb-site-footer">&copy; <?= (int)date('Y') ?> ConsultBook. All rights reserved.</footer>
    </div><!-- cb-main-area -->
  </div><!-- cb-app -->

    <!-- Version by file modification time so the browser always gets the current timer. -->
    <script src="js/idle_timeout.js?v=<?= (int) filemtime(__DIR__ . '/js/idle_timeout.js') ?>" defer></script>

</body>
</html>
