package com.chainwatch.detection;

import com.chainwatch.model.Alert;
import com.chainwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.List;

public class DetectionEngine {
    private final List<DetectionRule> rules;

    public DetectionEngine() {
        this.rules = new ArrayList<>();
        this.rules.add(new BruteForceRule());
        this.rules.add(new SqlInjectionRule());
        this.rules.add(new XssRule());
    }

    public List<Alert> run(List<LogEvent> events) {
        List<Alert> alerts = new ArrayList<>();
        for (DetectionRule rule : rules) {
            alerts.addAll(rule.evaluate(events));
        }
        return alerts;
    }
}