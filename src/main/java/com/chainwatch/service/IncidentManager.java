package com.chainwatch.service;

import com.chainwatch.detection.CorrelationRule;
import com.chainwatch.detection.DetectionEngine;
import com.chainwatch.detection.RiskScorer;
import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.IncidentStatus;
import com.chainwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class IncidentManager {
    private final DetectionEngine engine;
    private final CorrelationRule correlationRule;
    private final RiskScorer scorer;
    private final DatabaseManager db;

    public IncidentManager() {
        this(new DatabaseManager());
    }

    public IncidentManager(DatabaseManager db) {
        this.db = db;
        this.engine = new DetectionEngine();
        this.correlationRule = new CorrelationRule();
        this.scorer = new RiskScorer();
    }

    public List<Incident> analyze(List<LogEvent> events) {
        Map<String, Incident> byIp = new LinkedHashMap<>();
        Map<String, List<LogEvent>> eventsByIp = new LinkedHashMap<>();

        if (events != null && !events.isEmpty()) {
            for (LogEvent ev : events) {
                String ip = ev.getSourceIp();
                List<LogEvent> list = eventsByIp.get(ip);
                if (list == null) {
                    list = new ArrayList<>();
                    eventsByIp.put(ip, list);
                }
                list.add(ev);
            }

            List<Alert> alerts = engine.run(events);
            for (Alert alert : alerts) {
                String ip = alert.getSourceIp();
                Incident incident = byIp.get(ip);
                if (incident == null) {
                    incident = new Incident(ip);
                    byIp.put(ip, incident);
                }
                incident.addAlert(alert);
            }

            for (Map.Entry<String, List<LogEvent>> entry : eventsByIp.entrySet()) {
                String ip = entry.getKey();
                Alert chainAlert = correlationRule.detectChain(ip, entry.getValue());
                if (chainAlert != null) {
                    Incident incident = byIp.get(ip);
                    if (incident == null) {
                        incident = new Incident(ip);
                        byIp.put(ip, incident);
                    }
                    incident.addAlert(chainAlert);
                }
            }
        }

        List<Incident> incidents = new ArrayList<>(byIp.values());
        for (Incident incident : incidents) {
            scorer.score(incident);
            db.saveIncident(incident);
        }

        return incidents;
    }

    public void updateStatus(Incident incident, IncidentStatus status) {
        if (incident == null || status == null) {
            return;
        }
        incident.setStatus(status);
        db.updateIncidentStatus(incident.getSourceIp(), status);
    }

    public List<Incident> loadSaved() {
        return db.loadIncidents();
    }
}