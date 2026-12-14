-- Set on every account of a wallet with two or more accounts, whose scans may have stored outputs under the wrong
-- account. The account is rolled back and rescanned from its birthday when its next scan starts, which needs Rust
-- (events, webhooks, burn proof files), so it does not run here.
ALTER TABLE accounts ADD COLUMN mapping_rescan_pending INTEGER NOT NULL DEFAULT 0;
UPDATE accounts SET mapping_rescan_pending = 1 WHERE (SELECT COUNT(*) FROM accounts) >= 2;
