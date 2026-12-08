-- Set once the account's stored outputs have been checked for ones the wallet cannot spend alone. The check needs
-- the account's keys, so it runs when a scan of the account starts rather than here.
ALTER TABLE accounts ADD COLUMN exclusive_spend_checked INTEGER NOT NULL DEFAULT 0;

-- Set on a spent output the wallet cannot spend alone. The check leaves spent outputs as they are, so this stops any
-- path that moves the output back towards spendable (a reorg removing its spend, a revived or abandoned send) from
-- returning it to the funds: it is invalidated instead.
ALTER TABLE outputs ADD COLUMN not_exclusively_spendable INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_outputs_not_exclusively_spendable ON outputs(id) WHERE not_exclusively_spendable = 1;
