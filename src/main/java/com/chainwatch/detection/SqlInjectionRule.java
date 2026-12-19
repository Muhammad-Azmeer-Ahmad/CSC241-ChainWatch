package com.chainwatch.detection;

import com.chainwatch.model.Alert;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.WebAccessLogEvent;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public class SqlInjectionRule implements DetectionRule {
    private static final Pattern SQLI_PATTERN = Pattern.compile(
            "(?i)('\\s*OR\\s*'?\\d+'?\\s*=\\s*'?\\d+'?|UNION\\s+SELECT|DROP\\s+TABLE|;\\s*DROP|INSERT\\s+INTO|DELETE\\s+FROM|UPDATE\\s+\\w+\\s+SET|--\\s*$|/\\*.*\\*/)"
    );

    @Override
    public String getName() {
        return "SqlInjectionRule";
    }

    public boolean matches(WebAccessLogEvent event) {
        return SQLI_PATTERN.matcher(event.getUrl()).find();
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