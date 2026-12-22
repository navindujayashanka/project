<?php
/**
 * AETHER // GET /api/download_extension.php
 * Packages aether-lab/extension/ into a clean downloadable ZIP archive.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

if (!class_exists('ZipArchive')) {
    aether_json([
        'ok'    => false,
        'error' => 'PHP ZipArchive extension is not enabled. Copy the folder aether-lab/extension/ directly and load unpacked in chrome://extensions.',
    ], 501);
}

$extDir = realpath(dirname(__DIR__) . '/extension');
if ($extDir === false || !is_dir($extDir)) {
    aether_json(['ok' => false, 'error' => 'Extension folder not found.'], 404);
}

$tmpZip = tempnam(sys_get_temp_dir(), 'aether_ext_');
if ($tmpZip === false) {
    aether_json(['ok' => false, 'error' => 'Unable to create temporary archive.'], 500);
}

$zip = new ZipArchive();
if ($zip->open($tmpZip, ZipArchive::OVERWRITE) !== true) {
    @unlink($tmpZip);
    aether_json(['ok' => false, 'error' => 'Failed to initialize ZIP archive.'], 500);
}

$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($extDir, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::LEAVES_ONLY
);

foreach ($it as $file) {
    if (!$file->isFile()) {
        continue;
    }
    $fullPath = $file->getRealPath();
    if ($fullPath === false) {
        continue;
    }
    $relPath = ltrim(str_replace($extDir, '', $fullPath), DIRECTORY_SEPARATOR);
    $relPath = str_replace('\\', '/', $relPath);
    $zip->addFile($fullPath, 'aether-shield/' . $relPath);
}
$zip->close();

aether_security_headers();
header('Content-Type: application/zip');
header('Content-Disposition: attachment; filename="aether-shield-extension.zip"');
header('Content-Length: ' . filesize($tmpZip));
readfile($tmpZip);
@unlink($tmpZip);
exit;
