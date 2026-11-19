<?php
/**
 * ConsultBook - Public Page Footer
 *
 * Displays the copyright footer on public pages.
 * The original page headers and layouts are preserved.
 */

function cbRenderPublicFooter(): void
{
    echo '<footer class="cb-site-footer">&copy; '
        . (int) date('Y')
        . ' ConsultBook. All rights reserved.</footer>';
}
