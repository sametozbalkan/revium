-- Separate sequence per snapshot. No R1 publication or note is rewritten.
CREATE TABLE edit (
  snapshot TEXT NOT NULL REFERENCES snapshot(id),
  revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4096),
  record BLOB NOT NULL CHECK (length(record) BETWEEN 1 AND 4096),
  PRIMARY KEY(snapshot, revision)
) STRICT;
PRAGMA user_version = 4;
