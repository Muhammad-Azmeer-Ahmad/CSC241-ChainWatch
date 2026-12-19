package com.chainwatch.model;

import java.util.List;

public class Alert {
    private final String ruleName;
    private final String sourceIp;
    private final int threshold;
    private final int windowSeconds;
    private final List<LogEvent> evidence;

    public Alert(String ruleName, String sourceIp, int threshold, int windowSeconds, List<LogEvent> evidence) {
        this.ruleName = ruleName;
        this.sourceIp = sourceIp;
        this.threshold = threshold;
        this.windowSeconds = windowSeconds;
        this.evidence = evidence;
    }

    public String getRuleName() { return ruleName; }
    public String getSourceIp() { return sourceIp; }
    public int getThreshold() { return threshold; }
    public int getWindowSeconds() { return windowSeconds; }
    public List<LogEvent> getEvidence() { return evidence; }
}