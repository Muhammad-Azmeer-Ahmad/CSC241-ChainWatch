package com.chainwatch.model;

import java.util.ArrayList;
import java.util.List;

public class Incident {
    private final String sourceIp;
    private final List<Alert> alerts = new ArrayList<>();
    private IncidentStatus status = IncidentStatus.NEW;
    private int riskScore;
    private Severity severity = Severity.LOW;

    public Incident(String sourceIp) { this.sourceIp = sourceIp; }

    public String getSourceIp() { return sourceIp; }
    public List<Alert> getAlerts() { return alerts; }
    public IncidentStatus getStatus() { return status; }
    public int getRiskScore() { return riskScore; }
    public Severity getSeverity() { return severity; }

    public void addAlert(Alert alert) { alerts.add(alert); }
    public void setStatus(IncidentStatus status) { this.status = status; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public void setSeverity(Severity severity) { this.severity = severity; }
}