package com.chainwatch.detection;

import com.chainwatch.model.Alert;
import com.chainwatch.model.AuthLogEvent;
import com.chainwatch.model.LogEvent;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class BruteForceRule implements DetectionRule {
    private static final int THRESHOLD = 5;
    private static final int WINDOW_SECONDS = 60;

    @Override
    public String getName() {
        return "BruteForceRule";
    }

    @Override
    public List<Alert> evaluate(List<LogEvent> events) {
        Map<String, List<AuthLogEvent>> failedByIp = new HashMap<>();

        for (LogEvent event : events) {
            if (event instanceof AuthLogEvent auth && !auth.isSuccess()) {
                failedByIp.computeIfAbsent(auth.getSourceIp(), k -> new ArrayList<>()).add(auth);
            }
        }

        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<String, List<AuthLogEvent>> entry : failedByIp.entrySet()) {
            String ip = entry.getKey();
            List<AuthLogEvent> failedList = entry.getValue();
            failedList.sort(Comparator.comparing(LogEvent::getTimestamp));

            int start = 0;
            List<LogEvent> bestWindow = new ArrayList<>();

            for (int end = 0; end < failedList.size(); end++) {
                while (Duration.between(
                        failedList.get(start).getTimestamp(),
                        failedList.get(end).getTimestamp()
                ).getSeconds() > WINDOW_SECONDS) {
                    start++;
                }

                int windowSize = end - start + 1;
                if (windowSize >= THRESHOLD && windowSize > bestWindow.size()) {
                    bestWindow = new ArrayList<>(failedList.subList(start, end + 1));
                }
            }

            if (!bestWindow.isEmpty()) {
                alerts.add(new Alert(getName(), ip, THRESHOLD, WINDOW_SECONDS, bestWindow));
            }
        }

        return alerts;
    }
}