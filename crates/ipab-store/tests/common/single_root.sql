CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE blocks (
    cid TEXT PRIMARY KEY,
    codec INTEGER NOT NULL,
    size INTEGER NOT NULL,
    storage_version INTEGER NOT NULL,
    generation INTEGER NOT NULL
);
CREATE TABLE block_links (
    parent_cid TEXT NOT NULL,
    child_cid TEXT NOT NULL,
    PRIMARY KEY (parent_cid, child_cid)
);
CREATE TABLE staged (cid TEXT PRIMARY KEY, is_closure INTEGER NOT NULL, expires_utc_ms INTEGER NOT NULL);
CREATE TABLE old_heads (cid TEXT PRIMARY KEY, expires_utc_ms INTEGER NOT NULL);
CREATE TABLE pending_unlinks (storage_version INTEGER PRIMARY KEY, cid TEXT NOT NULL, size INTEGER NOT NULL);
CREATE TABLE active_uploads (id INTEGER NOT NULL, cid TEXT NOT NULL, PRIMARY KEY (id, cid));
CREATE INDEX active_by_cid ON active_uploads(cid);
CREATE TABLE upload_staging (cid TEXT PRIMARY KEY, utc INTEGER NOT NULL, mono INTEGER NOT NULL);
