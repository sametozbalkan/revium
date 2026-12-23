CREATE TABLE large_artifact (
  digest TEXT PRIMARY KEY CHECK (length(digest) = 64),
  size INTEGER NOT NULL CHECK (size BETWEEN 1 AND 536870912),
  chunk_size INTEGER NOT NULL CHECK (chunk_size BETWEEN 4096 AND 1048576),
  chunk_count INTEGER NOT NULL CHECK (chunk_count >= 1)
) STRICT;

CREATE TABLE artifact_chunk (
  digest TEXT NOT NULL REFERENCES large_artifact(digest),
  idx INTEGER NOT NULL CHECK (idx >= 0),
  data BLOB NOT NULL CHECK (length(data) BETWEEN 1 AND 1048576),
  PRIMARY KEY(digest, idx)
) STRICT;

CREATE TABLE analysis_cache (
  input_sha256 TEXT NOT NULL CHECK (length(input_sha256) = 64),
  debug_sha256 TEXT NOT NULL CHECK (length(debug_sha256) = 0 OR length(debug_sha256) = 64),
  recipe_hash TEXT NOT NULL CHECK (length(recipe_hash) BETWEEN 1 AND 128),
  analysis_version INTEGER NOT NULL CHECK (analysis_version >= 1),
  schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
  query_kind TEXT NOT NULL CHECK (length(query_kind) BETWEEN 1 AND 64),
  scope TEXT NOT NULL CHECK (length(scope) BETWEEN 1 AND 128),
  flags_hash TEXT NOT NULL CHECK (length(flags_hash) BETWEEN 1 AND 128),
  payload BLOB NOT NULL CHECK (length(payload) BETWEEN 1 AND 12582912),
  payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
  last_used INTEGER NOT NULL CHECK (last_used >= 0),
  PRIMARY KEY(
    input_sha256,
    debug_sha256,
    recipe_hash,
    analysis_version,
    schema_version,
    query_kind,
    scope,
    flags_hash
  )
) STRICT;

PRAGMA user_version = 5;
