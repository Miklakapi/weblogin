CREATE TABLE IF NOT EXISTS weblogin_sessions (
    id         TEXT    PRIMARY KEY,
    user_id    TEXT    NOT NULL,
    stamp      BLOB    NOT NULL,
    access     BLOB    NOT NULL,
    refresh    BLOB    NOT NULL,
    previous   BLOB,
    address    TEXT    NOT NULL,
    user_agent TEXT    NOT NULL,
    created    INTEGER NOT NULL, -- Times are Unix seconds.
    refreshed  INTEGER NOT NULL,
    expires    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS weblogin_sessions_of_user ON weblogin_sessions (user_id);
