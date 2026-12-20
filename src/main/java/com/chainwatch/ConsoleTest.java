package com.chainwatch;

import com.chainwatch.model.Admin;
import com.chainwatch.model.Alert;
import com.chainwatch.model.AuthLogEvent;
import com.chainwatch.model.Incident;
import com.chainwatch.model.IncidentStatus;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.LogType;
import com.chainwatch.model.User;
import com.chainwatch.model.WebAccessLogEvent;
import com.chainwatch.parser.ParseResult;
import com.chainwatch.service.DatabaseManager;
import com.chainwatch.service.IncidentManager;
import com.chainwatch.service.LogImporter;
import com.chainwatch.service.ReportExporter;
import com.chainwatch.service.UserManager;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class ConsoleTest {
    private static void deleteDatabase() {
        File dbFile = new File("data/chainwatch.db");
        if (dbFile.exists()) {
            dbFile.delete();
        }
    }

    public static void main(String[] args) {
        LogImporter importer = new LogImporter();
        IncidentManager manager = new IncidentManager();

        try {
            List<LogEvent> attackEvents = new ArrayList<>();
            attackEvents.addAll(importer.importFile(new File("sample-logs/auth_attack.log"), LogType.AUTH).getEvents());
            attackEvents.addAll(importer.importFile(new File("sample-logs/access_attack.log"), LogType.WEB).getEvents());

            List<Incident> attackIncidents = manager.analyze(attackEvents);
            System.out.println("=== Attack Logs Incidents: " + attackIncidents.size() + " ===");
            for (Incident incident : attackIncidents) {
                List<String> rules = new ArrayList<>();
                for (Alert alert : incident.getAlerts()) {
                    rules.add(alert.getRuleName());
                }
                System.out.println(incident.getSourceIp() + " | " + incident.getSeverity()
                        + " | score=" + incident.getRiskScore() + " | rules=" + rules);
            }

            // Persistence test: NEW IncidentManager loading saved incidents
            IncidentManager reloadedManager = new IncidentManager();
            List<Incident> saved = reloadedManager.loadSaved();
            System.out.println("=== Reloaded Saved Incidents: " + saved.size() + " ===");
            for (Incident incident : saved) {
                List<String> alertDetails = new ArrayList<>();
                for (Alert alert : incident.getAlerts()) {
                    List<Integer> lines = new ArrayList<>();
                    for (LogEvent ev : alert.getEvidence()) {
                        lines.add(ev.getLineNumber());
                    }
                    alertDetails.add(alert.getRuleName() + lines);
                }
                System.out.println(incident.getSourceIp() + " | " + incident.getSeverity()
                        + " | score=" + incident.getRiskScore()
                        + " | alerts=" + incident.getAlerts().size()
                        + " | evidence=" + alertDetails);
            }

            // Status persistence test ("survives a restart"): update 203.0.113.45 -> CLOSED
            for (Incident incident : attackIncidents) {
                if ("203.0.113.45".equals(incident.getSourceIp())) {
                    manager.updateStatus(incident, IncidentStatus.CLOSED);
                    break;
                }
            }
            IncidentManager afterStatusManager = new IncidentManager();
            List<Incident> afterStatusList = afterStatusManager.loadSaved();
            for (Incident incident : afterStatusList) {
                if ("203.0.113.45".equals(incident.getSourceIp())) {
                    System.out.println("=== Status Persistence (203.0.113.45 after reload): "
                            + incident.getStatus() + " ===");
                    break;
                }
            }

            // Run analyze twice -> incident count must stay 2 (no duplicates)
            reloadedManager.analyze(attackEvents);
            List<Incident> afterSecondRun = reloadedManager.loadSaved();
            System.out.println("=== After 2nd analyze() Incident Count: " + afterSecondRun.size() + " ===");

            // Alert counts JOIN + GROUP BY check
            DatabaseManager dbCheck = new DatabaseManager();
            Map<String, Integer> alertCounts = dbCheck.getAlertCountsByIp();
            System.out.println("=== Alert Counts By IP: " + alertCounts + " ===");

            // ReportExporter test
            ReportExporter exporter = new ReportExporter();
            File txtReport = new File("exports/test_report.txt");
            File csvReport = new File("exports/test_report.csv");
            exporter.export(attackIncidents, txtReport, "TXT");
            exporter.export(attackIncidents, csvReport, "CSV");
            System.out.println("=== ReportExporter Test ===");
            System.out.println("exports/test_report.txt size: " + txtReport.length() + " bytes");
            System.out.println("exports/test_report.csv size: " + csvReport.length() + " bytes");

            List<LogEvent> cleanEvents = new ArrayList<>();
            cleanEvents.addAll(importer.importFile(new File("sample-logs/auth_clean.log"), LogType.AUTH).getEvents());
            cleanEvents.addAll(importer.importFile(new File("sample-logs/access_clean.log"), LogType.WEB).getEvents());

            List<Incident> cleanIncidents = manager.analyze(cleanEvents);
            System.out.println("=== Clean Logs Incidents: " + cleanIncidents.size() + " ===");

            // Clean DB before negative test
            deleteDatabase();

            // Negative test: 3 failed logins + SQLi, NO successful login -> AttackChainRule must be absent
            String testIp = "198.51.100.99";
            LocalDateTime base = LocalDateTime.of(2026, 12, 20, 12, 0, 0);
            List<LogEvent> negativeEvents = new ArrayList<>();
            negativeEvents.add(new AuthLogEvent(base, testIp, "raw1", 1, "ali", false));
            negativeEvents.add(new AuthLogEvent(base.plusSeconds(10), testIp, "raw2", 2, "ali", false));
            negativeEvents.add(new AuthLogEvent(base.plusSeconds(20), testIp, "raw3", 3, "ali", false));
            negativeEvents.add(new WebAccessLogEvent(base.plusSeconds(30), testIp, "raw4", 4,
                    "GET", "/products.php?id=1' OR '1'='1", 200));

            IncidentManager negativeManager = new IncidentManager();
            List<Incident> negativeIncidents = negativeManager.analyze(negativeEvents);
            boolean hasChainRule = false;
            for (Incident incident : negativeIncidents) {
                for (Alert alert : incident.getAlerts()) {
                    if ("AttackChainRule".equals(alert.getRuleName())) {
                        hasChainRule = true;
                    }
                }
            }
            System.out.println("=== Negative Test (AttackChainRule present?): " + hasChainRule + " ===");

            // Clean DB after negative test so no test data is left behind
            deleteDatabase();

            // IntegrityChecker test: NEW -> UNCHANGED -> MODIFIED
            System.out.println("=== IntegrityChecker Tests ===");
            LogImporter integrityImporter = new LogImporter();
            File authAttackFile = new File("sample-logs/auth_attack.log");

            ParseResult firstImport = integrityImporter.importFile(authAttackFile, LogType.AUTH);
            System.out.println("1. First import status: " + firstImport.getIntegrityStatus()
                    + " | hash=" + firstImport.getFileHash());

            ParseResult secondImport = integrityImporter.importFile(authAttackFile, LogType.AUTH);
            System.out.println("2. Second import status: " + secondImport.getIntegrityStatus()
                    + " | hash=" + secondImport.getFileHash());

            File tempLog = new File("data/temp_integrity_auth.log");
            Files.copy(
                    authAttackFile.toPath(),
                    tempLog.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
            );
            ParseResult tempFirst = integrityImporter.importFile(tempLog, LogType.AUTH);
            Files.writeString(
                    tempLog.toPath(),
                    System.lineSeparator() + "Dec 20 01:00:00 server sshd[9999]: Failed password for invalid user test from 203.0.113.45 port 55555 ssh2",
                    StandardCharsets.UTF_8,
                    StandardOpenOption.APPEND
            );
            ParseResult tempModified = integrityImporter.importFile(tempLog, LogType.AUTH);
            System.out.println("3. Temp file before modify: " + tempFirst.getIntegrityStatus()
                    + " -> after append: " + tempModified.getIntegrityStatus());

            if (tempLog.exists()) {
                tempLog.delete();
            }
            deleteDatabase();
        } catch (IOException e) {
            System.out.println("Error: " + e.getMessage());
        }

        // UserManager tests
        System.out.println("=== UserManager Tests ===");
        DatabaseManager db = new DatabaseManager();
        UserManager userManager = new UserManager(db);

        User u1 = userManager.login("admin", "admin123");
        String u1Role = "null";
        if (u1 != null) {
            if (u1 instanceof Admin) {
                u1Role = "ADMIN";
            } else {
                u1Role = "ANALYST";
            }
        }
        System.out.println("1. login admin/admin123: " + u1Role);

        User u2 = userManager.login("admin", "wrong");
        System.out.println("2. login admin/wrong: " + u2);

        User u3 = userManager.login("analyst", "analyst123");
        String u3Role = "null";
        if (u3 != null) {
            if (u3 instanceof Admin) {
                u3Role = "ADMIN";
            } else {
                u3Role = "ANALYST";
            }
        }
        System.out.println("3. login analyst/analyst123: " + u3Role);

        userManager.addUser("test1", "pass123", "ANALYST");
        System.out.println("4. addUser test1 size: " + userManager.getAllUsers().size());

        try {
            userManager.addUser("test1", "pass123", "ANALYST");
            System.out.println("5. addUser duplicate test1: NOT rejected");
        } catch (Exception e) {
            System.out.println("5. addUser duplicate test1: " + e.getClass().getSimpleName() + " - " + e.getMessage());
        }

        try {
            userManager.addUser("test2", "", "ANALYST");
            System.out.println("6. addUser empty password: NOT rejected");
        } catch (Exception e) {
            System.out.println("6. addUser empty password: " + e.getClass().getSimpleName() + " - " + e.getMessage());
        }

        userManager.removeUser("test1");
        System.out.println("7. removeUser test1 size: " + userManager.getAllUsers().size());

        try {
            userManager.removeUser("admin");
            System.out.println("8. removeUser admin (last admin): NOT rejected");
        } catch (Exception e) {
            System.out.println("8. removeUser admin (last admin): " + e.getClass().getSimpleName() + " - " + e.getMessage());
        }

        String countSql = "SELECT COUNT(*) FROM users";
        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(countSql);
             ResultSet rs = stmt.executeQuery()) {
            if (rs.next()) {
                System.out.println("users table row count: " + rs.getInt(1));
            }
        } catch (SQLException e) {
            System.out.println("users table row count: ERROR - " + e.getMessage());
        }

        // Salting Test
        System.out.println("=== Salting Test ===");
        try {
            userManager.removeUser("salt1");
        } catch (Exception e) {
            // ignore if salt1 does not exist
        }
        try {
            userManager.removeUser("salt2");
        } catch (Exception e) {
            // ignore if salt2 does not exist
        }

        userManager.addUser("salt1", "same123", "ANALYST");
        userManager.addUser("salt2", "same123", "ANALYST");

        String salt1Salt = null;
        String salt1Hash = null;
        String salt2Salt = null;
        String salt2Hash = null;
        boolean plainPasswordFound = false;

        String saltSql = "SELECT username, salt, password_hash FROM users WHERE username IN ('salt1', 'salt2', 'admin', 'analyst')";
        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(saltSql);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                String username = rs.getString("username");
                String salt = rs.getString("salt");
                String hash = rs.getString("password_hash");

                String saltPreview = salt;
                if (salt != null && salt.length() > 10) {
                    saltPreview = salt.substring(0, 10);
                }
                String hashPreview = hash;
                int hashLen = 0;
                if (hash != null) {
                    hashLen = hash.length();
                    if (hash.length() > 10) {
                        hashPreview = hash.substring(0, 10);
                    }
                    if (hash.equals("same123") || hash.contains("same123")
                            || hash.equals("admin123") || hash.contains("admin123")) {
                        plainPasswordFound = true;
                    }
                }

                System.out.println(username + " | salt=" + saltPreview
                        + " | hash=" + hashPreview + " | len=" + hashLen);

                if ("salt1".equals(username)) {
                    salt1Salt = salt;
                    salt1Hash = hash;
                } else if ("salt2".equals(username)) {
                    salt2Salt = salt;
                    salt2Hash = hash;
                }
            }
        } catch (SQLException e) {
            System.out.println("Salting Test SQL error: " + e.getMessage());
        }

        boolean saltsEqual = salt1Salt != null && salt1Salt.equals(salt2Salt);
        boolean hashesEqual = salt1Hash != null && salt1Hash.equals(salt2Hash);
        System.out.println("salt1 vs salt2 salts equal: " + saltsEqual);
        System.out.println("salt1 vs salt2 hashes equal: " + hashesEqual);
        System.out.println("plain password found in any hash: " + plainPasswordFound);

        User s1 = userManager.login("salt1", "same123");
        String s1Role = "null";
        if (s1 != null) {
            if (s1 instanceof Admin) {
                s1Role = "ADMIN";
            } else {
                s1Role = "ANALYST";
            }
        }
        System.out.println("login salt1/same123: " + s1Role);

        User s1Wrong = userManager.login("salt1", "wrong");
        String s1WrongRole = "null";
        if (s1Wrong != null) {
            if (s1Wrong instanceof Admin) {
                s1WrongRole = "ADMIN";
            } else {
                s1WrongRole = "ANALYST";
            }
        }
        System.out.println("login salt1/wrong: " + s1WrongRole);

        userManager.removeUser("salt1");
        userManager.removeUser("salt2");
    }
}