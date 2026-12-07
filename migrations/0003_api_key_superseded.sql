-- The key that replaced this one on rotation. A key is rotated at most once.
ALTER TABLE api_keys ADD COLUMN superseded_by TEXT REFERENCES api_keys (id) ON DELETE SET NULL;
