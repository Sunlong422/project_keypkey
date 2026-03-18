CREATE DATABASE IF NOT EXISTS web_pro2;
USE web_pro2;

CREATE TABLE users (
  user_id       INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
  email         VARCHAR(320) NOT NULL,
  username      VARCHAR(64)  NOT NULL,
  password_hash TEXT         NOT NULL,
  created_at    TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_login    TIMESTAMP(6) NULL DEFAULT NULL,
  CONSTRAINT uq_users_email    UNIQUE KEY (email),
  CONSTRAINT uq_users_username UNIQUE KEY (username)
) ENGINE=InnoDB;

CREATE TABLE vault (
  vault_id           INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id            INT          NOT NULL,
  username           VARCHAR(128) NOT NULL,
  password_encrypted BLOB         NOT NULL,
  website            VARCHAR(255) NOT NULL,
  created_at         TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at         TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  CONSTRAINT fk_vault_user
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
  CONSTRAINT uq_vault_user_site_login
    UNIQUE KEY (user_id, website, username)
) ENGINE=InnoDB;
