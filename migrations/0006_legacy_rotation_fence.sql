-- Grace rotations from before 0003 left their predecessor live without a
-- successor, so it could be rotated again. Link each such key to its
-- successor: from the rotation audit record, or else from the key that the
-- same rotation inserted (same user and name, created when the old key last
-- changed; only a grace rotation changes a key that stays unrevoked).
UPDATE api_keys AS old SET superseded_by = coalesce(
    (
        SELECT successor.id
        FROM audit_log AS entry
        JOIN api_keys AS successor ON successor.id = entry.target_id
        WHERE entry.action = 'api_key.rotate'
          AND entry.outcome = 'success'
          AND entry.target_type = 'api_key'
          AND json_extract(entry.details, '$.previous_key_id') = old.id
          AND successor.user_id = old.user_id
          AND successor.id <> old.id
        ORDER BY entry.id
        LIMIT 1
    ),
    (
        SELECT successor.id
        FROM api_keys AS successor
        WHERE old.updated_at > old.created_at
          AND old.expires_at IS NOT NULL
          AND successor.user_id = old.user_id
          AND successor.name = old.name
          AND successor.created_at = old.updated_at
          AND successor.id <> old.id
        ORDER BY successor.id
        LIMIT 1
    )
)
WHERE old.superseded_by IS NULL AND old.revoked_at IS NULL;
