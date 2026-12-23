PRAGMA application_id = 0x52564d31;
PRAGMA user_version = 1;

CREATE TABLE artifact (
  digest TEXT PRIMARY KEY CHECK (length(digest) = 64),
  bytes BLOB CHECK (bytes IS NULL OR length(bytes) BETWEEN 1 AND 67108864)
) STRICT;

CREATE TABLE snapshot (
  id TEXT PRIMARY KEY CHECK (length(id) = 64),
  artifact TEXT NOT NULL REFERENCES artifact(digest),
  manifest BLOB NOT NULL CHECK (length(manifest) BETWEEN 1 AND 262144)
) STRICT;

-- One immutable local event per publication or annotation. A note never
-- activates a snapshot. Only a committed publication changes the selection.
CREATE TABLE event (
  revision INTEGER PRIMARY KEY,
  snapshot TEXT NOT NULL REFERENCES snapshot(id),
  va BLOB,
  note TEXT,
  CHECK ((va IS NULL AND note IS NULL) OR
         (va IS NOT NULL AND length(va) = 8 AND note IS NOT NULL AND
          length(CAST(note AS BLOB)) BETWEEN 1 AND 4096))
) STRICT;
CREATE INDEX notes_by_snapshot ON event(snapshot, revision) WHERE note IS NOT NULL;
CREATE INDEX imports ON event(revision) WHERE note IS NULL;
