package com.chainwatch.service;

import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.IncidentStatus;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.Severity;
import com.chainwatch.parser.AuthLogParser;
import com.chainwatch.parser.InvalidLogFormatException;
import com.chainwatch.parser.WebAccessLogParser;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class DatabaseManager {
    private static final String DB_URL = "jdbc:sqlite:data/chainwatch.db";

    private final AuthLogParser authParser = new AuthLogParser();
    private final WebAccessLogParser webParser = new WebAccessLogParser();

    public DatabaseManager() {
        ensureDataDirectory();
        initializeSchema();
    }

    public Connection getConnection() throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL);
        try (PreparedStatement fk = conn.prepareStatement("PRAGMA foreign_keys = ON")) {
            fk.execute();
        }
        return conn;
    }

    public void saveIncident(Incident incident) {
        if (incident == null || incident.getSourceIp() == null) {
            return;
        }

        String selectSql = "SELECT id, status FROM incidents WHERE source_ip = ?";
        String insertIncidentSql = "INSERT INTO incidents (source_ip, status, risk_score, severity) VALUES (?, ?, ?, ?)";
        String updateIncidentSql = "UPDATE incidents SET risk_score = ?, severity = ? WHERE id = ?";
        String deleteAlertsSql = "DELETE FROM alerts WHERE incident_id = ?";
        String insertAlertSql = "INSERT INTO alerts (incident_id, rule_name, source_ip, threshold, window_seconds) VALUES (?, ?, ?, ?, ?)";
        String insertEvidenceSql = "INSERT INTO evidence (alert_id, line_number, event_type, raw_line) VALUES (?, ?, ?, ?)";

        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try {
                int incidentId;
                try (PreparedStatement selectStmt = conn.prepareStatement(selectSql)) {
                    selectStmt.setString(1, incident.getSourceIp());
                    try (ResultSet rs = selectStmt.executeQuery()) {
                        if (rs.next()) {
                            incidentId = rs.getInt("id");
                            // Keep existing status in DB
                            try (PreparedStatement updateStmt = conn.prepareStatement(updateIncidentSql)) {
                                updateStmt.setInt(1, incident.getRiskScore());
                                updateStmt.setString(2, incident.getSeverity().name());
                                updateStmt.setInt(3, incidentId);
                                updateStmt.executeUpdate();
                            }
                        } else {
                            try (PreparedStatement insertStmt = conn.prepareStatement(insertIncidentSql, Statement.RETURN_GENERATED_KEYS)) {
                                insertStmt.setString(1, incident.getSourceIp());
                                insertStmt.setString(2, incident.getStatus().name());
                                insertStmt.setInt(3, incident.getRiskScore());
                                insertStmt.setString(4, incident.getSeverity().name());
                                insertStmt.executeUpdate();
                                try (ResultSet keys = insertStmt.getGeneratedKeys()) {
                                    if (!keys.next()) {
                                        throw new SQLException("Failed to retrieve generated incident id.");
                                    }
                                    incidentId = keys.getInt(1);
                                }
                            }
                        }
                    }
                }

                // Replace old alerts (cascades to evidence)
                try (PreparedStatement deleteStmt = conn.prepareStatement(deleteAlertsSql)) {
                    deleteStmt.setInt(1, incidentId);
                    deleteStmt.executeUpdate();
                }

                try (PreparedStatement alertStmt = conn.prepareStatement(insertAlertSql, Statement.RETURN_GENERATED_KEYS);
                     PreparedStatement evidenceStmt = conn.prepareStatement(insertEvidenceSql)) {
                    for (Alert alert : incident.getAlerts()) {
                        alertStmt.setInt(1, incidentId);
                        alertStmt.setString(2, alert.getRuleName());
                        alertStmt.setString(3, alert.getSourceIp());
                        alertStmt.setInt(4, alert.getThreshold());
                        alertStmt.setInt(5, alert.getWindowSeconds());
                        alertStmt.executeUpdate();

                        int alertId;
                        try (ResultSet keys = alertStmt.getGeneratedKeys()) {
                            if (!keys.next()) {
                                throw new SQLException("Failed to retrieve generated alert id.");
                            }
                            alertId = keys.getInt(1);
                        }

                        for (LogEvent ev : alert.getEvidence()) {
                            evidenceStmt.setInt(1, alertId);
                            evidenceStmt.setInt(2, ev.getLineNumber());
                            evidenceStmt.setString(3, ev.getType());
                            evidenceStmt.setString(4, ev.getRawLine());
                            evidenceStmt.executeUpdate();
                        }
                    }
                }

                conn.commit();
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to save incident for IP: " + incident.getSourceIp(), e);
        }
    }

    public List<Incident> loadIncidents() {
        List<Incident> incidents = new ArrayList<>();
        String incidentSql = "SELECT id, source_ip, status, risk_score, severity FROM incidents ORDER BY risk_score DESC, source_ip ASC";
        String alertSql = "SELECT id, rule_name, source_ip, threshold, window_seconds FROM alerts WHERE incident_id = ? ORDER BY id ASC";
        String evidenceSql = "SELECT line_number, event_type, raw_line FROM evidence WHERE alert_id = ? ORDER BY id ASC";

        try (Connection conn = getConnection();
             PreparedStatement incStmt = conn.prepareStatement(incidentSql);
             ResultSet incRs = incStmt.executeQuery()) {

            while (incRs.next()) {
                int incidentId = incRs.getInt("id");
                String sourceIp = incRs.getString("source_ip");
                String statusStr = incRs.getString("status");
                int riskScore = incRs.getInt("risk_score");
                String severityStr = incRs.getString("severity");

                Incident incident = new Incident(sourceIp);
                incident.setStatus(IncidentStatus.valueOf(statusStr));
                incident.setRiskScore(riskScore);
                incident.setSeverity(Severity.valueOf(severityStr));

                try (PreparedStatement alertStmt = conn.prepareStatement(alertSql)) {
                    alertStmt.setInt(1, incidentId);
                    try (ResultSet alertRs = alertStmt.executeQuery()) {
                        while (alertRs.next()) {
                            int alertId = alertRs.getInt("id");
                            String ruleName = alertRs.getString("rule_name");
                            String alertIp = alertRs.getString("source_ip");
                            int threshold = alertRs.getInt("threshold");
                            int windowSeconds = alertRs.getInt("window_seconds");

                            List<LogEvent> evidence = new ArrayList<>();
                            try (PreparedStatement evStmt = conn.prepareStatement(evidenceSql)) {
                                evStmt.setInt(1, alertId);
                                try (ResultSet evRs = evStmt.executeQuery()) {
                                    while (evRs.next()) {
                                        int lineNumber = evRs.getInt("line_number");
                                        String eventType = evRs.getString("event_type");
                                        String rawLine = evRs.getString("raw_line");

                                        try {
                                            LogEvent parsed;
                                            if ("AUTH".equalsIgnoreCase(eventType)) {
                                                parsed = authParser.parse(rawLine, lineNumber);
                                            } else {
                                                parsed = webParser.parse(rawLine, lineNumber);
                                            }
                                            if (parsed != null) {
                                                evidence.add(parsed);
                                            }
                                        } catch (InvalidLogFormatException e) {
                                            // Skip unparseable stored evidence line
                                        }
                                    }
                                }
                            }

                            incident.addAlert(new Alert(ruleName, alertIp, threshold, windowSeconds, evidence));
                        }
                    }
                }

                incidents.add(incident);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to load incidents", e);
        }

        return incidents;
    }

    public void updateIncidentStatus(String ip, IncidentStatus status) {
        if (ip == null || status == null) {
            return;
        }
        String sql = "UPDATE incidents SET status = ? WHERE source_ip = ?";
        try (Connection conn = getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, status.name());
            stmt.setString(2, ip);
            stmt.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update status for IP: " + ip, e);
        }
    }

    public Map<String, Integer> getAlertCountsByIp() {
        Map<String, Integer> counts = new LinkedHashMap<>();
        String sql = "SELECT i.source_ip, COUNT(a.id) AS alert_count "
                + "FROM incidents i "
                + "LEFT JOIN alerts a ON i.id = a.incident_id "
                + "GROUP BY i.source_ip "
                + "ORDER BY alert_count DESC, i.source_ip ASC";
        try (Connection conn = getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                counts.put(rs.getString("source_ip"), rs.getInt("alert_count"));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to get alert counts by IP", e);
        }
        return counts;
    }

    private void ensureDataDirectory() {
        File dir = new File("data");
        if (!dir.exists()) {
            dir.mkdirs();
        }
    }

    private void initializeSchema() {
        String schemaSql = loadSchemaSql();
        String[] statements = schemaSql.split(";");

        try (Connection conn = getConnection()) {
            for (String raw : statements) {
                String sql = raw.trim();
                if (!sql.isEmpty()) {
                    try (PreparedStatement stmt = conn.prepareStatement(sql)) {
                        stmt.execute();
                    }
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to initialize database schema", e);
        }
    }

    private String loadSchemaSql() {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("db/schema.sql")) {
            if (in == null) {
                throw new IllegalStateException("Could not find db/schema.sql on classpath");
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line).append("\n");
                }
            }
            return sb.toString();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read db/schema.sql", e);
        }
    }
    public String getStoredHash(String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        String sql = "SELECT sha256 FROM file_hashes WHERE path = ?";
        try (Connection conn = getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, path);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("sha256");
                }
                return null;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to read stored hash for path: " + path, e);
        }
    }

    public void saveHash(String path, String hash) {
        if (path == null || path.isBlank() || hash == null || hash.isBlank()) {
            return;
        }
        String sql = "INSERT INTO file_hashes (path, sha256, imported_at) VALUES (?, ?, CURRENT_TIMESTAMP) "
                + "ON CONFLICT(path) DO UPDATE SET sha256 = excluded.sha256, imported_at = CURRENT_TIMESTAMP";
        try (Connection conn = getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, path);
            stmt.setString(2, hash);
            stmt.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to save hash for path: " + path, e);
        }
    }
}