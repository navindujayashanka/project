<?php
/**
 * AETHER // AI Phishing Threat Lab — PDO MySQL Connection
 */

declare(strict_types=1);

require_once __DIR__ . '/app.php';

function aether_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $host = aether_env('AETHER_DB_HOST', 'db_host', '127.0.0.1');
    $port = aether_env('AETHER_DB_PORT', 'db_port', '3306');
    $name = aether_env('AETHER_DB_NAME', 'db_name', 'aether_lab');
    $user = aether_env('AETHER_DB_USER', 'db_user', 'root');
    $pass = aether_env('AETHER_DB_PASS', 'db_pass', '');

    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $host, $port, $name);
    $pdo = new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
    return $pdo;
}
