package com.chainwatch.service;

import com.chainwatch.model.Alert;
import com.chainwatch.model.AuthLogEvent;
import com.chainwatch.model.Incident;
import com.chainwatch.model.IncidentStatus;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.Severity;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class IncidentManager {
    // STUB: replace with real grouping and detection later
    public List<Incident> analyze(List<LogEvent> events) {
        LocalDateTime t = LocalDateTime.now();
        String ip = "203.0.113.45";
        List<LogEvent> evidence = new ArrayList<>();
        evidence.add(new AuthLogEvent(t, ip, "Failed password for admin from " + ip, 1, "admin", false));
        evidence.add(new AuthLogEvent(t.plusSeconds(8), ip, "Failed password for admin from " + ip, 2, "admin", false));

        Incident incident = new Incident(ip);
        incident.addAlert(new Alert("BruteForceRule", ip, 5, 60, evidence));
        incident.setRiskScore(70);
        incident.setSeverity(Severity.HIGH);

        List<Incident> result = new ArrayList<>();
        result.add(incident);
        return result;
    }

    public void updateStatus(Incident incident, IncidentStatus status) {
        incident.setStatus(status);
    }
}