package com.chainwatch;

import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.LogType;
import com.chainwatch.service.IncidentManager;
import com.chainwatch.service.LogImporter;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class ConsoleTest {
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

            List<LogEvent> cleanEvents = new ArrayList<>();
            cleanEvents.addAll(importer.importFile(new File("sample-logs/auth_clean.log"), LogType.AUTH).getEvents());
            cleanEvents.addAll(importer.importFile(new File("sample-logs/access_clean.log"), LogType.WEB).getEvents());

            List<Incident> cleanIncidents = manager.analyze(cleanEvents);
            System.out.println("=== Clean Logs Incidents: " + cleanIncidents.size() + " ===");
        } catch (IOException e) {
            System.out.println("Error: " + e.getMessage());
        }
    }
}