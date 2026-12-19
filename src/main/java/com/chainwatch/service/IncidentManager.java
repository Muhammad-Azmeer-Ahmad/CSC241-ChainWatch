package com.chainwatch.service;

import com.chainwatch.detection.CorrelationRule;
import com.chainwatch.detection.DetectionEngine;
import com.chainwatch.detection.RiskScorer;
import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.IncidentStatus;
import com.chainwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class IncidentManager {
    private final DetectionEngine detectionEngine = new DetectionEngine();
    private final CorrelationRule correlationRule = new CorrelationRule();
    private final RiskScorer riskScorer = new RiskScorer();

    public List<Incident> analyze(List<LogEvent> events) {
        Map<String, Incident> incidentsByIp = new HashMap<>();

        List<Alert> alerts = detectionEngine.run(events);
        for (Alert alert : alerts) {
            Incident incident = incidentsByIp.computeIfAbsent(alert.getSourceIp(), Incident::new);
            incident.addAlert(alert);
        }

        Map<String, List<LogEvent>> eventsByIp = new HashMap<>();
        for (LogEvent event : events) {
            eventsByIp.computeIfAbsent(event.getSourceIp(), k -> new ArrayList<>()).add(event);
        }

        for (Map.Entry<String, List<LogEvent>> entry : eventsByIp.entrySet()) {
            Alert chainAlert = correlationRule.detectChain(entry.getKey(), entry.getValue());
            if (chainAlert != null) {
                Incident incident = incidentsByIp.computeIfAbsent(entry.getKey(), Incident::new);
                incident.addAlert(chainAlert);
            }
        }

        List<Incident> result = new ArrayList<>(incidentsByIp.values());
        for (Incident incident : result) {
            riskScorer.score(incident);
        }

        result.sort(Comparator.comparingInt(Incident::getRiskScore).reversed());
        return result;
    }

    public void updateStatus(Incident incident, IncidentStatus status) {
        incident.setStatus(status);
    }
}