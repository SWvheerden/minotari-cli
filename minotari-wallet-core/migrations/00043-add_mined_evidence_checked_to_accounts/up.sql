-- Set once the account's sends marked mined have been checked for ones the wallet's scan has no record of in their
-- block. Those go back to broadcast. The check decodes the stored transactions, so it runs in Rust right after the
-- migrations (see `scan::mined_evidence_migration`) rather than here.
ALTER TABLE accounts ADD COLUMN mined_evidence_checked INTEGER NOT NULL DEFAULT 0;
