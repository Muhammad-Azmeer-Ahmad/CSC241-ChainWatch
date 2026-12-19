package com.chainwatch.service;

import com.chainwatch.detection.BruteForceRule;
import com.chainwatch.detection.DetectionRule;
import com.chainwatch.detection.SqlInjectionRule;
import com.chainwatch.detection.XssRule;
import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.IncidentStatus;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.Severity;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class IncidentManager {
    private final List<DetectionRule> rules;

    public IncidentManager() {
        this.rules = new ArrayList<>();
        this.rules.add(new BruteForceRule());
        this.rules.add(new SqlInjectionRule());
        this.rules.add(new XssRule());
    }

    public List<Incident> analyze(List<LogEvent> events) {
        Map<String, Incident> incidentsByIp = new HashMap<>();

        for (DetectionRule rule : rules) {
            List<Alert> alerts = rule.evaluate(events);
            for (Alert alert : alerts) {
                Incident incident = incidentsByIp.computeIfAbsent(alert.getSourceIp(), Incident::new);
                incident.addAlert(alert);
            }
        }

        List<Incident> result = new ArrayList<>(incidentsByIp.values());
        for (Incident incident : result) {
            int score = 0;
            boolean hasAuth = false;
            boolean hasWeb = false;

            for (Alert alert : incident.getAlerts()) {
                if ("BruteForceRule".equals(alert.getRuleName())) {
                    score += 40;
                    hasAuth = true;
                } else if ("SqlInjectionRule".equals(alert.getRuleName())) {
                    score += 35;
                    hasWeb = true;
                } else if ("XssRule".equals(alert.getRuleName())) {
                    score += 25;
                    hasWeb = true;
                }
            }

            if (hasAuth && hasWeb) {
                score += 20;
            }
            if (score > 100) {
                score = 100;
            }

            incident.setRiskScore(score);
            if (score >= 85) {
                incident.setSeverity(Severity.CRITICAL);
            } else if (score >= 60) {
                incident.setSeverity(Severity.HIGH);
            } else if (score >= 30) {
                incident.setSeverity(Severity.MEDIUM);
            } else {
                incident.setSeverity(Severity.LOW);
            }
        }

        return result;
    }

    public void updateStatus(Incident incident, IncidentStatus status) {
        incident.setStatus(status);
    }
}