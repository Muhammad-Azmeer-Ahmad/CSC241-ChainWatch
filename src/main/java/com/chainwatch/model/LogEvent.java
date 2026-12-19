package com.chainwatch.model;

import java.time.LocalDateTime;

public abstract class LogEvent {
    private final LocalDateTime timestamp;
    private final String sourceIp;
    private final String rawLine;
    private final int lineNumber;

    protected LogEvent(LocalDateTime timestamp, String sourceIp, String rawLine, int lineNumber) {
        this.timestamp = timestamp;
        this.sourceIp = sourceIp;
        this.rawLine = rawLine;
        this.lineNumber = lineNumber;
    }

    public LocalDateTime getTimestamp() { return timestamp; }
    public String getSourceIp() { return sourceIp; }
    public String getRawLine() { return rawLine; }
    public int getLineNumber() { return lineNumber; }

    public abstract String getType();
}