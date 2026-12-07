-- Set once the account's stored outputs have been checked for ones the wallet cannot spend alone. The check needs
-- the account's keys, so it runs when a scan of the account starts rather than here.
ALTER TABLE accounts ADD COLUMN exclusive_spend_checked INTEGER NOT NULL DEFAULT 0;
