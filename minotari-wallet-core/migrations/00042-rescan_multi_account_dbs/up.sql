-- Set on every account of a wallet that has, or ever had, two or more accounts, whose scans may have stored outputs
-- under the wrong account. A deleted account's row is gone, so the highest account id handed out (`accounts.id` is
-- AUTOINCREMENT) tells whether there ever was a second one. The account is rolled back and rescanned from its
-- birthday when its next scan starts, which needs Rust (events, webhooks, burn proof files), so it does not run here.
ALTER TABLE accounts ADD COLUMN mapping_rescan_pending INTEGER NOT NULL DEFAULT 0;
UPDATE accounts SET mapping_rescan_pending = 1
WHERE (SELECT COUNT(*) FROM accounts) >= 2
   OR (SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'accounts') >= 2;
