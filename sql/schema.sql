-- AI-Powered SOC Database Schema
-- Run: mysql -u root -p < sql/schema.sql

CREATE DATABASE IF NOT EXISTS soc_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE soc_db;

-- ===========================================
-- Network incidents (ML detections)
-- ===========================================
CREATE TABLE IF NOT EXISTS incidents (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    timestamp     DATETIME DEFAULT CURRENT_TIMESTAMP,
    src_ip        VARCHAR(45) NOT NULL,
    dst_ip        VARCHAR(45),
    src_port      INT,
    dst_port      INT,
    protocol      VARCHAR(20),
    attack_type   VARCHAR(50) NOT NULL,
    severity      ENUM('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'MEDIUM',
    confidence    FLOAT NOT NULL,
    is_blocked    BOOLEAN DEFAULT FALSE,
    country       VARCHAR(100),
    city          VARCHAR(100),
    isp           VARCHAR(200),
    abuse_score   INT DEFAULT 0,
    vt_positives  INT DEFAULT 0,
    narrative     TEXT,
    mitre_id      VARCHAR(20)  DEFAULT NULL,
    mitre_tactic  VARCHAR(50)  DEFAULT NULL,
    shap_values   JSON,
    raw_features  TEXT,
    status        VARCHAR(20)  DEFAULT 'NEW',
    analyst_notes TEXT,
    created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_timestamp (timestamp),
    INDEX idx_src_ip (src_ip),
    INDEX idx_attack_type (attack_type),
    INDEX idx_severity (severity)
);

-- ===========================================
-- Insider threat events
-- ===========================================
CREATE TABLE IF NOT EXISTS insider_events (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    timestamp       DATETIME DEFAULT CURRENT_TIMESTAMP,
    username        VARCHAR(100) NOT NULL,
    user_id         VARCHAR(50),
    department      VARCHAR(100),
    event_type      ENUM(
                        'OFF_HOURS_ACCESS',
                        'PRIVILEGE_ESCALATION',
                        'MASS_DATA_EXFIL',
                        'LATERAL_MOVEMENT',
                        'POLICY_VIOLATION',
                        'REPEATED_FAILED_LOGIN',
                        'SENSITIVE_ACCESS',
                        'UNUSUAL_DOWNLOAD',
                        'DATA_TRANSFER',    -- added: Live UBA agent & InsiderThreatDetector emit this
                        'RESOURCE_ACCESS'   -- added: Live UBA agent emits RESOURCE_ACCESS events
                    ) NOT NULL,
    severity        ENUM('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'MEDIUM',
    risk_score      FLOAT DEFAULT 0.0,
    source_system   VARCHAR(100),
    resource        VARCHAR(255),
    details         JSON,
    narrative       TEXT,
    is_investigated BOOLEAN DEFAULT FALSE,
    investigated_by VARCHAR(100),
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_username (username),
    INDEX idx_event_type (event_type),
    INDEX idx_timestamp (timestamp),
    INDEX idx_risk_score (risk_score)
);

-- ===========================================
-- User behaviour baselines
-- ===========================================
CREATE TABLE IF NOT EXISTS user_baselines (
    id                   INT AUTO_INCREMENT PRIMARY KEY,
    username             VARCHAR(100) UNIQUE NOT NULL,
    department           VARCHAR(100),
    typical_login_start  TIME DEFAULT '08:00:00',
    typical_login_end    TIME DEFAULT '18:00:00',
    avg_daily_downloads  FLOAT DEFAULT 0,
    avg_daily_logins     INT DEFAULT 0,
    normal_resources     JSON,
    risk_score           FLOAT DEFAULT 0.0,
    last_updated         DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_at           DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ===========================================
-- Blocked IPs
-- ===========================================
CREATE TABLE IF NOT EXISTS blocked_ips (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(45) UNIQUE NOT NULL,
    reason     VARCHAR(255),
    blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME,
    is_active  BOOLEAN DEFAULT TRUE,
    INDEX idx_ip (ip_address)
);

-- ===========================================
-- Attack statistics (aggregated)
-- ===========================================
CREATE TABLE IF NOT EXISTS attack_stats (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    stat_hour   DATETIME NOT NULL,
    attack_type VARCHAR(50) NOT NULL,
    count       INT DEFAULT 0,
    avg_confidence FLOAT,
    UNIQUE KEY unique_hour_type (stat_hour, attack_type)
);

-- ===========================================
-- Chat logs
-- ===========================================
CREATE TABLE IF NOT EXISTS chat_logs (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    timestamp  DATETIME DEFAULT CURRENT_TIMESTAMP,
    message    TEXT NOT NULL,
    response   TEXT NOT NULL,
    INDEX idx_timestamp (timestamp)
);

-- ===========================================
-- FP Dismissals (Block 3 alert suppression)
-- ===========================================
CREATE TABLE IF NOT EXISTS fp_dismissals (
    id                INT AUTO_INCREMENT PRIMARY KEY,
    incident_id       INT NOT NULL,
    reason_category   ENUM(
                          'known_scanner',
                          'dev_traffic',
                          'patch_window',
                          'vendor_tool',
                          'misconfigured_asset',
                          'other'
                      ) NOT NULL,
    free_text         VARCHAR(500),
    analyst           VARCHAR(100) DEFAULT 'analyst',
    confidence_rating ENUM('sure_fp', 'unsure') DEFAULT 'unsure',
    feature_hash      CHAR(32),
    timestamp         DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_reason (reason_category),
    INDEX idx_feature_hash (feature_hash),
    INDEX idx_fp_timestamp (timestamp)
);

-- ===========================================
-- Suppression Rules (proposed by FP engine)
-- ===========================================
CREATE TABLE IF NOT EXISTS suppression_rules (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    rule_json   JSON NOT NULL,
    ttl_days    INT DEFAULT 7,
    approved_by VARCHAR(100),
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    proposed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    is_active   BOOLEAN DEFAULT FALSE,
    INDEX idx_is_active (is_active)
);

-- ===========================================
-- Suppression Log (audit trail)
-- ===========================================
CREATE TABLE IF NOT EXISTS suppression_log (
    id               INT AUTO_INCREMENT PRIMARY KEY,
    rule_id          INT,
    incident_summary TEXT,
    suppressed_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_sl_rule_id (rule_id),
    INDEX idx_sl_suppressed_at (suppressed_at)
);

-- ===========================================
-- Seed demo user baselines
-- ===========================================
INSERT IGNORE INTO user_baselines (username, department, typical_login_start, typical_login_end, avg_daily_downloads, avg_daily_logins) VALUES
('alice.johnson', 'Finance',    '08:30:00', '17:30:00', 5.2,  3),
('bob.smith',     'IT',         '09:00:00', '18:00:00', 12.1, 5),
('carol.white',   'HR',         '08:00:00', '17:00:00', 2.3,  2),
('dave.lee',      'Executive',  '07:00:00', '19:00:00', 8.7,  4),
('eve.davis',     'Sales',      '09:30:00', '18:30:00', 15.4, 6);

-- ===========================================
-- Crown Jewels (high-value assets for Crystal Ball engine)
-- ===========================================
CREATE TABLE IF NOT EXISTS crown_jewels (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    ip          VARCHAR(45)  NOT NULL,
    type        VARCHAR(50)  NOT NULL,
    criticality ENUM('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'MEDIUM',
    notes       TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_criticality (criticality)
);

INSERT IGNORE INTO crown_jewels (name, ip, type, criticality) VALUES
('Core Database Server',  '10.0.0.10', 'Database',    'CRITICAL'),
('Active Directory DC',   '10.0.0.1',  'Identity',    'CRITICAL'),
('Finance File Share',    '10.0.0.20', 'File Server', 'HIGH'),
('HR Data Store',         '10.0.0.21', 'File Server', 'HIGH'),
('Customer Portal (Web)', '10.0.0.80', 'Web Server',  'HIGH'),
('Backup Server',         '10.0.0.99', 'Backup',      'MEDIUM'),
('Dev / CI Server',       '10.0.0.50', 'Build System','MEDIUM');


-- ===========================================
-- Endpoint Agents / Connected Machines (Phase 1)
-- ===========================================
CREATE TABLE IF NOT EXISTS machines (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    machine_id      VARCHAR(64) UNIQUE NOT NULL,
    api_key         VARCHAR(64) NOT NULL,
    hostname        VARCHAR(255),
    os              VARCHAR(100),
    ip_address      VARCHAR(45),
    first_seen      DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_seen       DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    events_today    INT DEFAULT 0,
    anomalies_today INT DEFAULT 0,
    status          ENUM('ACTIVE','INACTIVE','ISOLATED') DEFAULT 'ACTIVE',
    INDEX idx_machine_id (machine_id),
    INDEX idx_api_key    (api_key),
    INDEX idx_last_seen  (last_seen)
);

CREATE TABLE IF NOT EXISTS agent_anomalies (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    machine_id   VARCHAR(64) NOT NULL,
    hostname     VARCHAR(255),
    src_ip       VARCHAR(45),
    anomaly_type VARCHAR(100) NOT NULL,
    severity     ENUM('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'MEDIUM',
    description  TEXT,
    raw_events   JSON,
    timestamp    DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_aa_machine   (machine_id),
    INDEX idx_aa_timestamp (timestamp)
);

CREATE TABLE IF NOT EXISTS correlated_incidents (
    id                    INT AUTO_INCREMENT PRIMARY KEY,
    chain_id              VARCHAR(64) UNIQUE NOT NULL,
    chain_type            VARCHAR(200) NOT NULL,
    src_ip                VARCHAR(45),
    machine_id            VARCHAR(64),
    severity              ENUM('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'HIGH',
    constituent_ids       JSON,
    first_event_timestamp DATETIME,
    last_event_timestamp  DATETIME,
    status                ENUM('OPEN','ACKNOWLEDGED','RESOLVED') DEFAULT 'OPEN',
    created_at            DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_ci_src_ip   (src_ip),
    INDEX idx_ci_severity (severity),
    INDEX idx_ci_status   (status)
);

CREATE TABLE IF NOT EXISTS alert_settings (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    channel      ENUM('SLACK','EMAIL') NOT NULL,
    destination  VARCHAR(500) NOT NULL,
    min_severity ENUM('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'HIGH',
    is_active    BOOLEAN DEFAULT TRUE,
    label        VARCHAR(100),
    created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role          ENUM('analyst','admin') DEFAULT 'analyst',
    is_active     BOOLEAN DEFAULT TRUE,
    last_login    DATETIME,
    created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT IGNORE INTO users (username, password_hash, role) VALUES 
('admin',   'scrypt:32768:8:1$5TIMN7XzqMnHTsC5$878f9be98c30ac6ec55bead2df040542639e6a614109e2865574ad696788b8828aee31c9d1ad44ed8fa314c433e38fa6cdb69d3ac7f93a7b64205eac54b3944b', 'admin'),
('analyst', 'scrypt:32768:8:1$RVyrNstkCK6RRn37$f76fb36cf37fb5d06cc791a94def418e4523a14e1a49fc8f202931401dff51deb4b26ab580a06a3a7f079b3c50c84e8375f941a09babfe5326e4df27edae2cad', 'analyst');

-- Patch existing rows in case hashes were previously seeded incorrectly
UPDATE users SET password_hash='scrypt:32768:8:1$5TIMN7XzqMnHTsC5$878f9be98c30ac6ec55bead2df040542639e6a614109e2865574ad696788b8828aee31c9d1ad44ed8fa314c433e38fa6cdb69d3ac7f93a7b64205eac54b3944b' WHERE username='admin';
UPDATE users SET password_hash='scrypt:32768:8:1$RVyrNstkCK6RRn37$f76fb36cf37fb5d06cc791a94def418e4523a14e1a49fc8f202931401dff51deb4b26ab580a06a3a7f079b3c50c84e8375f941a09babfe5326e4df27edae2cad' WHERE username='analyst';
