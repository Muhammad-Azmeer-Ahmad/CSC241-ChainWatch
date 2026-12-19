package com.chainwatch.detection;

import com.chainwatch.model.Alert;
import com.chainwatch.model.LogEvent;

import java.util.List;

public interface DetectionRule {
    String getName();
    List<Alert> evaluate(List<LogEvent> events);
}