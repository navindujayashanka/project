-- ============================================================================
-- AETHER // AI Phishing Threat Lab
-- Database Schema: MySQL 8.0+ / MariaDB 10.6+ (InnoDB, utf8mb4)
-- POC Notice: Includes anonymized baseline telemetry & sample blocked seeds.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `aether_lab`
  DEFAULT CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `aether_lab`;

-- Admin / Analyst accounts (password_hash generated via bcrypt/Argon2id)
CREATE TABLE IF NOT EXISTS `users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `email` VARCHAR(191) NOT NULL,
  `name` VARCHAR(120) NOT NULL,
  `role` ENUM('analyst', 'admin') NOT NULL DEFAULT 'admin',
  `password_hash` VARCHAR(255) NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_aether_users_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Unified Threat Scans (Text, URL, Email, and/or Image metadata)
CREATE TABLE IF NOT EXISTS `scans` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `public_id` CHAR(12) NOT NULL,
  `source` ENUM('web', 'extension', 'context_menu', 'simulator') NOT NULL DEFAULT 'web',
  `input_type` ENUM('text', 'url', 'image', 'combined') NOT NULL DEFAULT 'text',
  `domain` VARCHAR(255) NULL DEFAULT NULL,
  `ioc_hash` CHAR(64) NOT NULL,
  `similarity_key` CHAR(16) NOT NULL,
  `redacted_preview` VARCHAR(280) NULL DEFAULT NULL,
  `image_meta_json` JSON NULL DEFAULT NULL,
  `score` TINYINT UNSIGNED NOT NULL DEFAULT 0,
  `verdict` ENUM('SAFE', 'SUSPICIOUS', 'MALICIOUS') NOT NULL DEFAULT 'SAFE',
  `provider_used` VARCHAR(48) NOT NULL DEFAULT 'heuristics-offline',
  `is_fallback` TINYINT(1) NOT NULL DEFAULT 1,
  `signals_json` JSON NOT NULL,
  `recommended_action` VARCHAR(500) NOT NULL DEFAULT '',
  `country_code` CHAR(2) NOT NULL DEFAULT 'UN',
  `status` ENUM('open', 'blocked', 'reported', 'false_positive', 'resolved') NOT NULL DEFAULT 'open',
  `encrypted_notes` TEXT NULL DEFAULT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_aether_scans_public_id` (`public_id`),
  KEY `idx_aether_scans_domain` (`domain`),
  KEY `idx_aether_scans_verdict_status` (`verdict`, `status`),
  KEY `idx_aether_scans_similarity` (`similarity_key`),
  KEY `idx_aether_scans_country` (`country_code`),
  KEY `idx_aether_scans_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Blocked domains synchronized to the Manifest V3 browser extension
CREATE TABLE IF NOT EXISTS `blocked_domains` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `domain` VARCHAR(255) NOT NULL,
  `category` ENUM('phishing', 'smishing', 'malware', 'impersonation', 'spam') NOT NULL DEFAULT 'phishing',
  `reason` VARCHAR(255) NOT NULL DEFAULT '',
  `source_scan_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_aether_blocked_domain` (`domain`),
  KEY `idx_aether_blocked_active` (`active`),
  CONSTRAINT `fk_blocked_source_scan`
    FOREIGN KEY (`source_scan_id`) REFERENCES `scans` (`id`)
    ON DELETE SET NULL
    ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Encrypted Authority / CERT / SOC Dispatch Packets (never fakes live gov API send)
CREATE TABLE IF NOT EXISTS `authority_reports` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `report_code` CHAR(16) NOT NULL,
  `scan_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `agency_target` VARCHAR(120) NOT NULL DEFAULT 'CERT / Cybercrime Cell (Draft Dispatch)',
  `ioc_hash` CHAR(64) NOT NULL,
  `domain` VARCHAR(255) NULL DEFAULT NULL,
  `encrypted_payload` MEDIUMTEXT NOT NULL,
  `dispatch_status` ENUM('draft_ready', 'exported', 'acknowledged_manual') NOT NULL DEFAULT 'draft_ready',
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_aether_report_code` (`report_code`),
  KEY `idx_aether_reports_scan_id` (`scan_id`),
  CONSTRAINT `fk_reports_scan`
    FOREIGN KEY (`scan_id`) REFERENCES `scans` (`id`)
    ON DELETE SET NULL
    ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Integrity-protected append-only Audit Logs
CREATE TABLE IF NOT EXISTS `audit_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `actor` VARCHAR(80) NOT NULL DEFAULT 'system',
  `action` VARCHAR(64) NOT NULL,
  `target_ref` VARCHAR(64) NULL DEFAULT NULL,
  `encrypted_detail` TEXT NULL DEFAULT NULL,
  `entry_hash` CHAR(64) NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_aether_audit_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- Seed POC Data (clearly labeled as simulated baseline entries)
-- ----------------------------------------------------------------------------
-- To create an admin user securely (never commit plaintext passwords):
--   php -r "echo password_hash('YourStrongPass!', PASSWORD_BCRYPT);"
-- Then:
--   INSERT INTO users (email, name, role, password_hash)
--   VALUES ('admin@aether.local', 'AETHER Analyst', 'admin', '<PASTE_HASH>');
-- ----------------------------------------------------------------------------

INSERT IGNORE INTO `blocked_domains` (`domain`, `category`, `reason`, `active`) VALUES
  ('doc-sign-aether.cloud', 'phishing', 'POC seed: simulated executive spear-phish domain', 1),
  ('sso-verify-token.net', 'phishing', 'POC seed: simulated AiTM reverse-proxy login lure', 1),
  ('express-track.info', 'smishing', 'POC seed: simulated customs surcharge SMS lure', 1),
  ('xn--pple-43d.com', 'impersonation', 'POC seed: IDN punycode homograph domain', 1);

INSERT IGNORE INTO `scans`
  (`public_id`, `source`, `input_type`, `domain`, `ioc_hash`, `similarity_key`, `redacted_preview`, `score`, `verdict`, `provider_used`, `is_fallback`, `signals_json`, `recommended_action`, `country_code`, `status`)
VALUES
  (
    'AET26SEED001', 'web', 'url', 'doc-sign-aether.cloud',
    '11aa22bb33cc44dd55ee66ff00112233445566778899aabbccddeeff00112233',
    'CLU-DOCSIGN-01',
    'https://doc-sign-aether.cloud/review/99412 — Executive Q4 board sign-off lure',
    94, 'MALICIOUS', 'heuristics-offline', 1,
    JSON_ARRAY(
      JSON_OBJECT('label', 'Lookalike brand/auth domain', 'severity', 'high', 'detail', 'Domain impersonates internal DocuSign workflow.'),
      JSON_OBJECT('label', 'Executive urgency cue', 'severity', 'high', 'detail', 'Deadline pressure targeting leadership approval.')
    ),
    'Block domain across browser extension and generate CERT dispatch packet.',
    'US', 'blocked'
  ),
  (
    'AET26SEED002', 'extension', 'url', 'sso-verify-token.net',
    '22bb33cc44dd55ee66ff00112233445566778899aabbccddeeff001122334455',
    'CLU-SSOAITM-02',
    'https://sso-verify-token.net/revoke-session — Fake Frankfurt sign-in alert',
    96, 'MALICIOUS', 'heuristics-offline', 1,
    JSON_ARRAY(
      JSON_OBJECT('label', 'AiTM credential proxy pattern', 'severity', 'high', 'detail', 'Path references token revocation outside official IdP.'),
      JSON_OBJECT('label', 'Blocklist match', 'severity', 'high', 'detail', 'Previously flagged in AETHER extension feed.')
    ),
    'Enforce passkey/FIDO2 sign-in and block domain.',
    'DE', 'reported'
  ),
  (
    'AET26SEED003', 'context_menu', 'text', 'express-track.info',
    '33cc44dd55ee66ff00112233445566778899aabbccddeeff0011223344556677',
    'CLU-SMISHFEE-03',
    'Customs hold SMS requesting $1.85 surcharge via express-track.info',
    88, 'MALICIOUS', 'heuristics-offline', 1,
    JSON_ARRAY(
      JSON_OBJECT('label', 'Micro-fee smishing lure', 'severity', 'high', 'detail', 'Small card surcharge lowers victim skepticism.'),
      JSON_OBJECT('label', 'Short-lived info TLD', 'severity', 'medium', 'detail', 'Domain matches courier impersonation template.')
    ),
    'Block sender URL and warn mobile recipients.',
    'IN', 'blocked'
  ),
  (
    'AET26SEED004', 'web', 'combined', 'secure-kyc-update.xyz',
    '44dd55ee66ff00112233445566778899aabbccddeeff00112233445566778899',
    'CLU-KYCRENEW-04',
    'Screenshot upload: fake bank KYC popup + http://secure-kyc-update.xyz',
    82, 'MALICIOUS', 'heuristics-offline', 1,
    JSON_ARRAY(
      JSON_OBJECT('label', 'Risky TLD (.xyz)', 'severity', 'medium', 'detail', 'Frequently abused in credential kits.'),
      JSON_OBJECT('label', 'Plaintext HTTP', 'severity', 'medium', 'detail', 'No TLS encryption on form target.')
    ),
    'Quarantine and prepare abuse report.',
    'GB', 'open'
  ),
  (
    'AET26SEED005', 'web', 'text', 'corp-invoice-sync.top',
    '55ee66ff00112233445566778899aabbccddeeff00112233445566778899aa00',
    'CLU-DOCSIGN-01',
    'Shared invoice review request pointing to corp-invoice-sync.top',
    71, 'SUSPICIOUS', 'heuristics-offline', 1,
    JSON_ARRAY(
      JSON_OBJECT('label', 'Campaign similarity cluster', 'severity', 'medium', 'detail', 'Shares lure phrasing with CLU-DOCSIGN-01.')
    ),
    'Verify sender out-of-band before opening.',
    'SG', 'open'
  ),
  (
    'AET26SEED006', 'web', 'url', 'xn--pple-43d.com',
    '66ff00112233445566778899aabbccddeeff00112233445566778899aa001122',
    'CLU-IDNLOOK-05',
    'https://xn--pple-43d.com/verify — Punycode lookalike login page',
    91, 'MALICIOUS', 'heuristics-offline', 1,
    JSON_ARRAY(
      JSON_OBJECT('label', 'Punycode / IDN homograph', 'severity', 'high', 'detail', 'xn-- encoded domain mimics a major vendor.')
    ),
    'Block immediately and advise users to check URL bar.',
    'BR', 'blocked'
  ),
  (
    'AET26SEED007', 'web', 'url', 'github.com',
    '77ff00112233445566778899aabbccddeeff00112233445566778899aa001133',
    'CLU-CLEANREF-00',
    'https://github.com/security — Verified platform security documentation',
    6, 'SAFE', 'heuristics-offline', 1,
    JSON_ARRAY(
      JSON_OBJECT('label', 'No threat signals matched', 'severity', 'safe', 'detail', 'HTTPS transport on recognized domain.')
    ),
    'No action required.',
    'US', 'resolved'
  );
