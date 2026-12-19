CREATE TABLE IF NOT EXISTS users (
                                     username TEXT PRIMARY KEY,
                                     password_hash TEXT NOT NULL,
                                     salt TEXT NOT NULL,
                                     role TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
                                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                                         source_ip TEXT NOT NULL UNIQUE,
                                         status TEXT NOT NULL,
                                         risk_score INTEGER NOT NULL,
                                         severity TEXT NOT NULL,
                                         created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS alerts (
                                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                                      incident_id INTEGER NOT NULL,
                                      rule_name TEXT NOT NULL,
                                      source_ip TEXT NOT NULL,
                                      threshold INTEGER NOT NULL,
                                      window_seconds INTEGER NOT NULL,
                                      FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
    );

CREATE TABLE IF NOT EXISTS evidence (
                                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                                        alert_id INTEGER NOT NULL,
                                        line_number INTEGER NOT NULL,
                                        event_type TEXT NOT NULL,
                                        raw_line TEXT NOT NULL,
                                        FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
    );
CREATE TABLE IF NOT EXISTS file_hashes (
                                           path TEXT PRIMARY KEY,
                                           sha256 TEXT NOT NULL,
                                           imported_at TEXT DEFAULT CURRENT_TIMESTAMP
);