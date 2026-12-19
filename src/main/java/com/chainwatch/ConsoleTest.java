package com.chainwatch;

import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.LogType;
import com.chainwatch.parser.ParseResult;
import com.chainwatch.service.IncidentManager;
import com.chainwatch.service.LogImporter;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class ConsoleTest {
    public static void main(String[] args) {
        LogImporter importer = new LogImporter();
        List<LogEvent> allEvents = new ArrayList<>();

        try {
            ParseResult authResult = importer.importFile(new File("sample-logs/auth_attack.log"), LogType.AUTH);
            ParseResult webResult = importer.importFile(new File("sample-logs/access_attack.log"), LogType.WEB);

            System.out.println("auth_attack.log: " + authResult.getEvents().size() + " parsed, skipped=" + authResult.getSkippedLines());
            System.out.println("access_attack.log: " + webResult.getEvents().size() + " parsed, skipped=" + webResult.getSkippedLines());
            System.out.println();

            allEvents.addAll(authResult.getEvents());
            allEvents.addAll(webResult.getEvents());
        } catch (IOException e) {
            System.out.println("Error: " + e.getMessage());
            return;
        }

        IncidentManager manager = new IncidentManager();
        List<Incident> incidents = manager.analyze(allEvents);

        System.out.println("=== Incidents Detected: " + incidents.size() + " ===");
        for (Incident incident : incidents) {
            System.out.println("IP: " + incident.getSourceIp()
                    + " | Risk: " + incident.getRiskScore()
                    + " | Severity: " + incident.getSeverity()
                    + " | Status: " + incident.getStatus());

            for (Alert alert : incident.getAlerts()) {
                List<Integer> lines = new ArrayList<>();
                for (LogEvent ev : alert.getEvidence()) {
                    lines.add(ev.getLineNumber());
                }
                System.out.println("  - Alert: " + alert.getRuleName() + " | Evidence lines: " + lines);
            }
        }
    }
}