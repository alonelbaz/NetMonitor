-- NetMonitor - users table
-- Dev DB: SQLite (netmonitor.db) | Production DB: PostgreSQL
-- Fields match the sign up.html form: Full Name, Work/Admin Email, Password, Assigned Operational Role

CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name      TEXT    NOT NULL,
    email          TEXT    NOT NULL UNIQUE,
    password_hash  TEXT,                       -- NULL for accounts created via Google/GitHub sign-in
    role           TEXT    NOT NULL CHECK (role IN ('admin', 'viewer')) DEFAULT 'viewer',
    oauth_provider TEXT,                       -- 'google' / 'github' / NULL for a normal email+password account
    created_at     TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);

-- Reports sent by the TCP monitoring client (server.py / client.py)
CREATE TABLE IF NOT EXISTS device_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname        TEXT NOT NULL,
    ip_address      TEXT,
    cpu_percent     REAL,
    memory_percent  REAL,
    disk_percent    REAL,
    devices_found   INTEGER,
    reported_at     TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Devices added manually from the website dashboard (not discovered by an ARP scan)
CREATE TABLE IF NOT EXISTS manual_devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    ip_address  TEXT NOT NULL,
    mac_address TEXT,
    added_by    INTEGER REFERENCES users(id),
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
