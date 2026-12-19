package com.chainwatch.detection;

import com.chainwatch.model.Alert;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.WebAccessLogEvent;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public class XssRule implements DetectionRule {
    private static final Pattern XSS_PATTERN = Pattern.compile(
            "(?i)(<\\s*script\\b[^>]*>|</\\s*script\\s*>|<\\s*img\\b[^>]*onerror\\s*=|javascript\\s*:|on\\w+\\s*=\\s*['\"]?alert\\s*\\(|alert\\s*\\()"
    );

    @Override
    public String getName() {
        return "XssRule";
    }

    public boolean matches(WebAccessLogEvent event) {
        return XSS_PATTERN.matcher(event.getUrl()).find();
    }

    @Override
    public List<Alert> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> hitsByIp = new HashMap<>();

        for (LogEvent event : events) {
            if (event instanceof WebAccessLogEvent web) {
                if (matches(web)) {
                    hitsByIp.computeIfAbsent(web.getSourceIp(), k -> new ArrayList<>()).add(web);
                }
            }
        }

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> entry : hitsByIp.entrySet()) {
            alerts.add(new Alert(getName(), entry.getKey(), 1, 0, entry.getValue()));
        }

        return alerts;
    }
}