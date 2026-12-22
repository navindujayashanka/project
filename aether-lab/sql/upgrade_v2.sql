-- ============================================================================
-- AETHER // Schema Migration: Guest Quota, User History, Authorities & Alerts
-- Safe to run on top of an existing aether_lab database (MySQL 8+ / MariaDB).
-- ============================================================================

USE `aether_lab`;

-- Link scans to registered user accounts (nullable for guest quick scans)
ALTER TABLE `scans`
  ADD COLUMN IF NOT EXISTS `user_id` BIGINT UNSIGNED NULL DEFAULT NULL AFTER `public_id`,
  ADD COLUMN IF NOT EXISTS `attack_type` VARCHAR(48) NOT NULL DEFAULT 'phishing' AFTER `input_type`,
  ADD INDEX IF NOT EXISTS `idx_aether_scans_user` (`user_id`);

-- Allow standard registered member role alongside analyst/admin
ALTER TABLE `users`
  MODIFY COLUMN `role` ENUM('user', 'analyst', 'admin') NOT NULL DEFAULT 'user';

-- Regional Cybercrime / CERT Authority Directory (real public contact references)
CREATE TABLE IF NOT EXISTS `authorities` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `country_code` CHAR(2) NOT NULL,
  `agency_name` VARCHAR(140) NOT NULL,
  `portal_url` VARCHAR(255) NOT NULL,
  `contact_email` VARCHAR(191) NOT NULL DEFAULT '',
  `helpline` VARCHAR(64) NOT NULL DEFAULT '',
  `focus` VARCHAR(160) NOT NULL DEFAULT 'Phishing, cyber fraud & malware',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_auth_country_agency` (`country_code`, `agency_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Community Attack Notifications (anonymized alerts from high-risk scans)
CREATE TABLE IF NOT EXISTS `threat_notifications` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `scan_public_id` CHAR(12) NOT NULL,
  `country_code` CHAR(2) NOT NULL DEFAULT 'UN',
  `attack_type` VARCHAR(48) NOT NULL DEFAULT 'phishing',
  `domain` VARCHAR(255) NULL DEFAULT NULL,
  `severity` ENUM('MEDIUM', 'HIGH', 'CRITICAL') NOT NULL DEFAULT 'HIGH',
  `score` TINYINT UNSIGNED NOT NULL DEFAULT 0,
  `title` VARCHAR(160) NOT NULL,
  `summary` VARCHAR(280) NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_notif_created` (`created_at`),
  KEY `idx_notif_country` (`country_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Per-user notification read state
CREATE TABLE IF NOT EXISTS `user_notification_reads` (
  `user_id` BIGINT UNSIGNED NOT NULL,
  `notification_id` BIGINT UNSIGNED NOT NULL,
  `read_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`user_id`, `notification_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO `authorities` (`country_code`, `agency_name`, `portal_url`, `contact_email`, `helpline`, `focus`) VALUES
  ('IN', 'CERT-In (Indian Computer Emergency Response Team)', 'https://www.cert-in.org.in/', 'incident@cert-in.org.in', '1930 (Cyber Fraud)', 'Phishing, financial fraud, ransomware, incident reporting'),
  ('IN', 'National Cyber Crime Reporting Portal', 'https://cybercrime.gov.in/', '', '1930', 'Online financial fraud, fake apps, impersonation'),
  ('US', 'CISA (Cybersecurity & Infrastructure Security Agency)', 'https://www.cisa.gov/report', 'report@cisa.gov', '', 'Phishing, malware, critical infrastructure incidents'),
  ('US', 'FBI IC3 (Internet Crime Complaint Center)', 'https://www.ic3.gov/', '', '', 'Business email compromise, smishing, online scams'),
  ('GB', 'NCSC Suspicious Email Reporting Service', 'https://www.ncsc.gov.uk/collection/phishing-scam-reports', 'report@phishing.gov.uk', '', 'UK phishing emails and fake websites'),
  ('DE', 'BSI (Federal Office for Information Security)', 'https://www.bsi.bund.de/', 'certbund@bsi.bund.de', '', 'German CERT incidents and phishing sites'),
  ('SG', 'SingCERT (Cyber Security Agency of Singapore)', 'https://www.csa.gov.sg/singcert', 'singcert@csa.gov.sg', '', 'Phishing domains, scams, malware'),
  ('BR', 'CERT.br (Brazilian Computer Emergency Response)', 'https://cert.br/', 'cert@cert.br', '', 'Abuse, phishing, and botnet incidents'),
  ('GLOBAL', 'Anti-Phishing Working Group (APWG)', 'https://apwg.org/reportphishing/', 'reportphishing@apwg.org', '', 'Global phishing URL & email forwarding');

INSERT IGNORE INTO `threat_notifications`
  (`scan_public_id`, `country_code`, `attack_type`, `domain`, `severity`, `score`, `title`, `summary`)
VALUES
  ('AET26SEED001', 'US', 'spear-phishing', 'doc-sign-aether.cloud', 'CRITICAL', 94, 'Executive DocuSign Lure Reported', 'Lookalike board-deck review portal flagged in US cluster CLU-DOCSIGN-01.'),
  ('AET26SEED002', 'DE', 'aitm-phishing', 'sso-verify-token.net', 'CRITICAL', 96, 'AiTM SSO Token Proxy Active', 'Fake Frankfurt sign-in alert attempting session cookie interception.'),
  ('AET26SEED003', 'IN', 'smishing', 'express-track.info', 'HIGH', 88, 'Customs Micro-Fee Smishing Wave', 'SMS surcharge lure ($1.85) directing victims to card-harvesting link.'),
  ('AET26SEED006', 'BR', 'homograph', 'xn--pple-43d.com', 'CRITICAL', 91, 'IDN Punycode Spoof Detected', 'Encoded lookalike domain mimicking a major consumer account portal.');
