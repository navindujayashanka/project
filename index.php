<?php
/**
 * InfinityFree-compatible root entrypoint.
 * Redirects htdocs/index.php directly into the AETHER Threat Lab web app.
 */
declare(strict_types=1);
header('Location: aether-lab/public/index.php', true, 302);
exit;
