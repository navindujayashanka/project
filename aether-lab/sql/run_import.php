<?php
/**
 * AETHER & AegisAI — CLI-only Database Importer (supports MySQL 8 caching_sha2_password)
 * Run from CMD/PowerShell:
 *   c:\xampp\php\php.exe c:\xampp\htdocs\p1\aether-lab\sql\run_import.php
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only.\n");
}

$host = getenv('DB_HOST') ?: '127.0.0.1';
$port = getenv('DB_PORT') ?: '3306';
$user = getenv('DB_USER') ?: 'root';
$pass = getenv('DB_PASS') ?: '1234';

$files = [
    __DIR__ . '/install_all.sql',
    dirname(__DIR__, 2) . '/aegis-web/sql/schema.sql',
];

try {
    $pdo = new PDO(
        sprintf('mysql:host=%s;port=%s;charset=utf8mb4', $host, $port),
        $user,
        $pass,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
    );
    echo "Connected to MySQL ({$host}:{$port}) as {$user}\n";

    foreach ($files as $file) {
        if (!is_file($file)) {
            echo "SKIP (not found): {$file}\n";
            continue;
        }
        $sql = file_get_contents($file);
        if ($sql === false) {
            continue;
        }
        // Remove single-line SQL comments starting with --
        $lines = preg_split('/\R/', $sql) ?: [];
        $clean = [];
        foreach ($lines as $line) {
            $trim = ltrim($line);
            if (str_starts_with($trim, '--')) {
                continue;
            }
            $clean[] = $line;
        }
        $statements = explode(';', implode("\n", $clean));
        $count = 0;
        foreach ($statements as $stmt) {
            $stmt = trim($stmt);
            if ($stmt === '') {
                continue;
            }
            $pdo->exec($stmt);
            $count++;
        }
        echo "OK: Imported {$count} statements from {$file}\n";
    }

    // Ensure v2 columns exist on older MySQL 8 `aether_lab.scans` tables (idempotent)
    $pdo->exec('USE `aether_lab`');
    $cols = $pdo->query("SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'aether_lab' AND TABLE_NAME = 'scans'")->fetchAll(PDO::FETCH_COLUMN);
    if (!in_array('user_id', $cols, true)) {
        $pdo->exec('ALTER TABLE `scans` ADD COLUMN `user_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `public_id`');
        $pdo->exec('ALTER TABLE `scans` ADD INDEX `idx_aether_scans_user` (`user_id`)');
        echo "OK: Added user_id column to aether_lab.scans\n";
    }
    if (!in_array('attack_type', $cols, true)) {
        $pdo->exec("ALTER TABLE `scans` ADD COLUMN `attack_type` VARCHAR(48) NOT NULL DEFAULT 'phishing' AFTER `input_type`");
        echo "OK: Added attack_type column to aether_lab.scans\n";
    }

    echo "All databases imported successfully!\n";
} catch (Throwable $e) {
    echo "ERROR: " . $e->getMessage() . "\n";
    exit(1);
}
