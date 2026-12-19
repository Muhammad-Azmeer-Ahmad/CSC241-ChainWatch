package com.chainwatch.detection;

import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.Severity;

public class RiskScorer {
    public void score(Incident incident) {
        int sum = 0;

        for (Alert alert : incident.getAlerts()) {
            String name = alert.getRuleName();
            if ("BruteForceRule".equals(name)) {
                sum += 30;
            } else if ("SqlInjectionRule".equals(name)) {
                sum += 40;
            } else if ("XssRule".equals(name)) {
                sum += 30;
            } else if ("AttackChainRule".equals(name)) {
                sum += 50;
            }
        }

        int finalScore = Math.min(100, sum);
        incident.setRiskScore(finalScore);

        if (finalScore >= 90) {
            incident.setSeverity(Severity.CRITICAL);
        } else if (finalScore >= 60) {
            incident.setSeverity(Severity.HIGH);
        } else if (finalScore >= 30) {
            incident.setSeverity(Severity.MEDIUM);
        } else {
            incident.setSeverity(Severity.LOW);
        }
    }
}