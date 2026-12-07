-- A local-only conversation only ever uses local backends, also when its
-- model later gains cloud routes.
ALTER TABLE conversations ADD COLUMN local_only INTEGER NOT NULL DEFAULT 0 CHECK (local_only IN (0, 1));
