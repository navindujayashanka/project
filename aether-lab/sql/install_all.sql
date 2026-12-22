-- ============================================================================
-- AETHER // AI Phishing Threat Lab — Consolidated Fresh/Upgrade Schema (v2.1)
-- Safe & idempotent: run this single file in phpMyAdmin or MySQL CLI.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `aether_lab`
  DEFAULT CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `aether_lab`;

CREATE TABLE IF NOT EXISTS `users` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `email` VARCHAR(191) NOT NULL,
  `name` VARCHAR(120) NOT NULL,
  `role` ENUM('user', 'analyst', 'admin') NOT NULL DEFAULT 'user',
  `password_hash` VARCHAR(255) NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_aether_users_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `scans` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `public_id` CHAR(12) NOT NULL,
  `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
  `source` ENUM('web', 'extension', 'context_menu', 'simulator') NOT NULL DEFAULT 'web',
  `input_type` ENUM('text', 'url', 'image', 'combined') NOT NULL DEFAULT 'text',
  `attack_type` VARCHAR(48) NOT NULL DEFAULT 'phishing',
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
  KEY `idx_aether_scans_user` (`user_id`),
  KEY `idx_aether_scans_domain` (`domain`),
  KEY `idx_aether_scans_verdict_status` (`verdict`, `status`),
  KEY `idx_aether_scans_similarity` (`similarity_key`),
  KEY `idx_aether_scans_country` (`country_code`),
  KEY `idx_aether_scans_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE `users`
  MODIFY COLUMN `role` ENUM('user', 'analyst', 'admin') NOT NULL DEFAULT 'user';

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
  KEY `idx_aether_blocked_active` (`active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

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
  UNIQUE KEY `uq_aether_report_code` (`report_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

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
  KEY `idx_notif_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `user_notification_reads` (
  `user_id` BIGINT UNSIGNED NOT NULL,
  `notification_id` BIGINT UNSIGNED NOT NULL,
  `read_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`user_id`, `notification_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Seed baseline data (idempotent)
INSERT IGNORE INTO `blocked_domains` (`domain`, `category`, `reason`, `active`) VALUES
  ('doc-sign-aether.cloud', 'phishing', 'POC seed: simulated executive spear-phish domain', 1),
  ('sso-verify-token.net', 'phishing', 'POC seed: simulated AiTM reverse-proxy login lure', 1),
  ('express-track.info', 'smishing', 'POC seed: simulated customs surcharge SMS lure', 1),
  ('xn--pple-43d.com', 'impersonation', 'POC seed: IDN punycode homograph domain', 1);

INSERT IGNORE INTO `scans`
  (`public_id`, `source`, `input_type`, `attack_type`, `domain`, `ioc_hash`, `similarity_key`, `redacted_preview`, `score`, `verdict`, `provider_used`, `is_fallback`, `signals_json`, `recommended_action`, `country_code`, `status`)
VALUES
  ('AET26SEED001','web','url','spear-phishing','doc-sign-aether.cloud','11aa22bb33cc44dd55ee66ff00112233445566778899aabbccddeeff00112233','CLU-DOCSIGN-01','https://doc-sign-aether.cloud/review/99412 — Executive Q4 board sign-off lure',94,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Lookalike brand/auth domain','severity','high','detail','Domain impersonates internal DocuSign workflow.','weight',42),JSON_OBJECT('label','Executive urgency cue','severity','high','detail','Deadline pressure targeting leadership approval.','weight',32)),'Block domain and generate CERT dispatch packet.','US','blocked'),
  ('AET26SEED002','extension','url','aitm-phishing','sso-verify-token.net','22bb33cc44dd55ee66ff00112233445566778899aabbccddeeff001122334455','CLU-SSOAITM-02','https://sso-verify-token.net/revoke-session — Fake Frankfurt sign-in alert',96,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','AiTM credential proxy pattern','severity','high','detail','Path references token revocation outside official IdP.','weight',54),JSON_OBJECT('label','Blocklist match','severity','high','detail','Previously flagged in AETHER extension feed.','weight',42)),'Enforce passkey/FIDO2 sign-in and block domain.','DE','reported'),
  ('AET26SEED003','context_menu','text','smishing','express-track.info','33cc44dd55ee66ff00112233445566778899aabbccddeeff0011223344556677','CLU-SMISHFEE-03','Customs hold SMS requesting $1.85 surcharge via express-track.info',88,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Micro-fee smishing lure','severity','high','detail','Small card surcharge lowers victim skepticism.','weight',46)),'Block sender URL and warn mobile recipients.','IN','blocked'),
  ('AET26SEED004','web','combined','credential-harvest','secure-kyc-update.xyz','44dd55ee66ff00112233445566778899aabbccddeeff00112233445566778899','CLU-KYCRENEW-04','Screenshot upload: fake bank KYC popup + http://secure-kyc-update.xyz',82,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Risky TLD (.xyz)','severity','medium','detail','Frequently abused in credential kits.','weight',28)),'Quarantine and prepare abuse report.','GB','open'),
  ('AET26SEED005','web','text','spear-phishing','corp-invoice-sync.top','55ee66ff00112233445566778899aabbccddeeff00112233445566778899aa00','CLU-DOCSIGN-01','Shared invoice review request pointing to corp-invoice-sync.top',58,'SUSPICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Campaign similarity cluster','severity','medium','detail','Shares lure phrasing with CLU-DOCSIGN-01.','weight',26)),'Verify sender out-of-band before opening.','SG','open'),
  ('AET26SEED006','web','url','homograph','xn--pple-43d.com','66ff00112233445566778899aabbccddeeff00112233445566778899aa001122','CLU-IDNLOOK-05','https://xn--pple-43d.com/verify — Punycode lookalike login page',91,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Punycode / IDN homograph','severity','high','detail','xn-- encoded domain mimics a major vendor.','weight',48)),'Block immediately and advise users to check URL bar.','BR','blocked'),
  ('AET26SEED007','web','url','phishing','github.com','77ff00112233445566778899aabbccddeeff00112233445566778899aa001133','CLU-CLEANREF-00','https://github.com/security — Verified platform security documentation',12,'SAFE','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','No threat signals matched','severity','safe','detail','HTTPS transport on recognized domain.','weight',0)),'No action required.','US','resolved');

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
