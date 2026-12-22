-- ============================================================================
-- AegisAI Suite (CONNEXION '26 Stage 01 — Swift Studios)
-- Database Schema: MySQL 8.0+ / MariaDB 10.6+ (InnoDB, utf8mb4)
-- POC Notice: Contains sample baseline records clearly labeled as POC data.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `aegis_suite`
  DEFAULT CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `aegis_suite`;

-- Optional analyst/admin accounts for authenticated triage actions
CREATE TABLE IF NOT EXISTS `users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `email` VARCHAR(191) NOT NULL,
  `name` VARCHAR(120) NOT NULL,
  `role` ENUM('analyst', 'admin') NOT NULL DEFAULT 'analyst',
  `password_hash` VARCHAR(255) NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Unified incident & scan ledger across all 5 protection tracks
-- Privacy rule: password & identity tracks NEVER store raw secrets;
-- input_hash stores SHA-256 and input_preview stores redacted metadata only.
CREATE TABLE IF NOT EXISTS `scans_incidents` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `public_id` CHAR(12) NOT NULL,
  `track` ENUM('phishing', 'bullying', 'identity', 'misinfo', 'password') NOT NULL,
  `source` ENUM('web', 'extension', 'context_menu', 'webmail') NOT NULL DEFAULT 'web',
  `input_hash` CHAR(64) NOT NULL,
  `input_preview` VARCHAR(240) NULL DEFAULT NULL,
  `score` TINYINT UNSIGNED NOT NULL DEFAULT 0,
  `level` ENUM('LOW RISK', 'MODERATE', 'HIGH RISK') NOT NULL DEFAULT 'LOW RISK',
  `status` ENUM('open', 'quarantined', 'confirmed_phish', 'false_positive', 'resolved') NOT NULL DEFAULT 'open',
  `signals_json` JSON NOT NULL,
  `notes` TEXT NULL DEFAULT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_scans_public_id` (`public_id`),
  KEY `idx_scans_track_level` (`track`, `level`),
  KEY `idx_scans_status_created` (`status`, `created_at`),
  KEY `idx_scans_input_hash` (`input_hash`),
  KEY `idx_scans_created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Append-only audit trail for every scan, sync, and analyst triage change
CREATE TABLE IF NOT EXISTS `incident_events` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `incident_id` BIGINT UNSIGNED NOT NULL,
  `actor_type` ENUM('system', 'analyst', 'extension') NOT NULL DEFAULT 'system',
  `action` VARCHAR(64) NOT NULL,
  `meta_json` JSON NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_events_incident_id` (`incident_id`),
  KEY `idx_events_created_at` (`created_at`),
  CONSTRAINT `fk_incident_events_incident`
    FOREIGN KEY (`incident_id`) REFERENCES `scans_incidents` (`id`)
    ON DELETE CASCADE
    ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Configurable domain allowlist & blocklist overrides for the Phishing engine
CREATE TABLE IF NOT EXISTS `domain_lists` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `entry_type` ENUM('allow', 'block') NOT NULL,
  `pattern` VARCHAR(255) NOT NULL,
  `reason` VARCHAR(255) NOT NULL DEFAULT '',
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_domain_lists_pattern` (`pattern`),
  KEY `idx_domain_lists_type` (`entry_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- POC Seed Data (idempotent via INSERT IGNORE)
-- To create an analyst login without hardcoding credentials, run:
--   php -r "echo password_hash('CHANGE_ME_STRONG_PASS', PASSWORD_BCRYPT);"
-- and insert the resulting hash into `users`.
-- ----------------------------------------------------------------------------

INSERT IGNORE INTO `domain_lists` (`entry_type`, `pattern`, `reason`) VALUES
  ('allow', 'google.com', 'Verified reference domain (POC baseline)'),
  ('allow', 'github.com', 'Verified developer platform (POC baseline)'),
  ('allow', 'microsoft.com', 'Verified vendor domain (POC baseline)'),
  ('allow', 'localhost', 'Local development workbench'),
  ('block', 'secure-verify-otp.xyz', 'Simulated credential lure domain (POC seed)'),
  ('block', 'paypa1-account-check.top', 'Simulated homograph phishing domain (POC seed)'),
  ('block', 'xn--pple-43d.com', 'Simulated IDN punycode spoof (POC seed)');

INSERT IGNORE INTO `scans_incidents`
  (`public_id`, `track`, `source`, `input_hash`, `input_preview`, `score`, `level`, `status`, `signals_json`, `notes`)
VALUES
  (
    'AEG26POC0001',
    'phishing',
    'extension',
    'a3f1b8c2d9e4051627384950a1b2c3d4e5f60718293a4b5c6d7e8f9011223344',
    'http://secure-verify-otp.xyz/login?urgent=1',
    92,
    'HIGH RISK',
    'quarantined',
    JSON_ARRAY(
      JSON_OBJECT('code', 'BLOCKLIST_MATCH', 'label', 'Domain blocklist match', 'severity', 'high', 'detail', 'Matched pattern: secure-verify-otp.xyz', 'weight', 60),
      JSON_OBJECT('code', 'RISKY_TLD', 'label', 'High-risk TLD (.xyz)', 'severity', 'medium', 'detail', 'Top-level domain frequently abused in phishing campaigns.', 'weight', 15),
      JSON_OBJECT('code', 'INSECURE_HTTP', 'label', 'Plaintext HTTP transport', 'severity', 'medium', 'detail', 'URL does not enforce HTTPS encryption.', 'weight', 12),
      JSON_OBJECT('code', 'URGENCY_PATH', 'label', 'Urgency/OTP path keywords', 'severity', 'low', 'detail', 'Path/query contains high-pressure tokens.', 'weight', 10)
    ),
    'POC seed sample: flagged by simulated blocklist + heuristic cues.'
  ),
  (
    'AEG26POC0002',
    'identity',
    'web',
    'b4e2c9d1e8f3062738495061b2c3d4e5f60718293a4b5c6d7e8f90122334455',
    'Redacted PII snippet: [EMAIL_REDACTED] • [CARD_REDACTED] • session jump IN -> DE (1.2h)',
    78,
    'HIGH RISK',
    'open',
    JSON_ARRAY(
      JSON_OBJECT('code', 'PII_CARD', 'label', 'Payment card pattern detected', 'severity', 'high', 'detail', 'Luhn-valid card number redacted before storage.', 'weight', 35),
      JSON_OBJECT('code', 'IMPOSSIBLE_TRAVEL', 'label', 'Impossible-travel session cue', 'severity', 'high', 'detail', 'Country changed IN -> DE within 1.2 hours.', 'weight', 33),
      JSON_OBJECT('code', 'PII_EMAIL', 'label', 'Email address exposed', 'severity', 'low', 'detail', '1 email address automatically redacted.', 'weight', 10)
    ),
    'POC seed sample: raw values never persisted.'
  ),
  (
    'AEG26POC0003',
    'misinfo',
    'context_menu',
    'c5d3a0e2f7a4173849506172c3d4e5f60718293a4b5c6d7e8f9013344556677',
    'FORWARD IMMEDIATELY to 10 groups before banks freeze ATMs tonight!!',
    68,
    'MODERATE',
    'open',
    JSON_ARRAY(
      JSON_OBJECT('code', 'CHAIN_AMPLIFY', 'label', 'Chain-forwarding prompt', 'severity', 'high', 'detail', 'Pressures readers to redistribute urgently.', 'weight', 28),
      JSON_OBJECT('code', 'ATTRIBUTION_GAP', 'label', 'No verifiable source cited', 'severity', 'medium', 'detail', 'Contains no official URL, agency, or date.', 'weight', 22),
      JSON_OBJECT('code', 'SENSATIONAL_TONE', 'label', 'Sensationalist framing', 'severity', 'medium', 'detail', 'Excessive uppercase/exclamation cues detected.', 'weight', 18)
    ),
    'POC seed sample: heuristic misinformation checklist.'
  ),
  (
    'AEG26POC0004',
    'bullying',
    'web',
    'd6c4b1f3a8b5284950617283d4e5f60718293a4b5c6d7e8f901445566778899',
    'Nobody wants you in this group chat, stop showing up.',
    54,
    'MODERATE',
    'open',
    JSON_ARRAY(
      JSON_OBJECT('code', 'EXCLUSION_CUE', 'label', 'Social exclusion language', 'severity', 'medium', 'detail', 'Phrase attempts to isolate a target from a peer group.', 'weight', 34),
      JSON_OBJECT('code', 'HOSTILE_DIRECTIVE', 'label', 'Dismissive/hostile tone', 'severity', 'medium', 'detail', 'Direct negative command aimed at a recipient.', 'weight', 20)
    ),
    'POC seed sample: includes constructive rephrase guidance.'
  ),
  (
    'AEG26POC0005',
    'password',
    'web',
    'e7b5c2a4b9c6395061728394e5f60718293a4b5c6d7e8f90155667788990011',
    '[zero-knowledge audit • 16 chars • 4/4 classes • ~92 bits]',
    12,
    'LOW RISK',
    'resolved',
    JSON_ARRAY(
      JSON_OBJECT('code', 'STRONG_LENGTH', 'label', 'Healthy length (>= 14 chars)', 'severity', 'safe', 'detail', 'Resists offline brute-force guesswork.', 'weight', 0),
      JSON_OBJECT('code', 'CLASS_DIVERSITY', 'label', '4/4 character classes', 'severity', 'safe', 'detail', 'Lowercase, uppercase, digits, and symbols present.', 'weight', 0)
    ),
    'POC seed sample: metadata-only audit, zero raw password stored.'
  );

INSERT IGNORE INTO `incident_events` (`incident_id`, `actor_type`, `action`, `meta_json`)
SELECT `id`, 'system', 'poc_seed_created', JSON_OBJECT('note', 'Initial CONNEXION 26 Stage 01 sample record')
FROM `scans_incidents`
WHERE `public_id` IN ('AEG26POC0001', 'AEG26POC0002', 'AEG26POC0003', 'AEG26POC0004', 'AEG26POC0005')
  AND NOT EXISTS (
    SELECT 1 FROM `incident_events` ie WHERE ie.`incident_id` = `scans_incidents`.`id`
  );
