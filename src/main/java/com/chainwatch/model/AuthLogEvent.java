package com.chainwatch.model;

import java.time.LocalDateTime;

public class AuthLogEvent extends LogEvent {
    private final String username;
    private final boolean success;

    public AuthLogEvent(LocalDateTime timestamp, String sourceIp, String rawLine,
                        int lineNumber, String username, boolean success) {
        super(timestamp, sourceIp, rawLine, lineNumber);
        this.username = username;
        this.success = success;
    }

    public String getUsername() { return username; }
    public boolean isSuccess() { return success; }

    @Override
    public String getType() { return "AUTH"; }
}