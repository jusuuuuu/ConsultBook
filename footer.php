    </main>

    <!-- ConsultBook Session Timeout Warning -->
    <div
        id="cb-idle-warning"
        class="cb-idle-overlay"
        hidden
        data-remaining-seconds="<?= (int) max(
            0,
            ($_SESSION['last_activity'] ?? time())
            + CB_IDLE_TIMEOUT_SECONDS
            - time()
        ) ?>"
        data-warning-seconds="<?= (int) CB_IDLE_WARNING_SECONDS ?>"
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
                For your security, ConsultBook will sign you
                out after six minutes without activity.
            </p>

            <p class="cb-idle-countdown">
                Time remaining:
                <strong id="cb-idle-countdown">1:00</strong>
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

    <script src="js/idle_timeout.js" defer></script>

</body>
</html>
