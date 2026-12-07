-- Reservation leases and the price basis booked at reservation time.
-- The orphan sweeper settles a pending event only after its lease expired
-- (NULL: created_at plus the configured reservation timeout), and charges it
-- with the stored pricing snapshot (a ModelPricing JSON object).
ALTER TABLE usage_events ADD COLUMN lease_expires_at INTEGER;
ALTER TABLE usage_events ADD COLUMN pricing_snapshot TEXT CHECK (pricing_snapshot IS NULL OR json_valid(pricing_snapshot));
