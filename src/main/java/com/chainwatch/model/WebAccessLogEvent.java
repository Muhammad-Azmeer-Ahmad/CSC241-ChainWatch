package com.chainwatch.model;

import java.time.LocalDateTime;

public class WebAccessLogEvent extends LogEvent {
    private final String method;
    private final String url;
    private final int statusCode;

    public WebAccessLogEvent(LocalDateTime timestamp, String sourceIp, String rawLine,
                             int lineNumber, String method, String url, int statusCode) {
        super(timestamp, sourceIp, rawLine, lineNumber);
        this.method = method;
        this.url = url;
        this.statusCode = statusCode;
    }

    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public int getStatusCode() { return statusCode; }

    @Override
    public String getType() { return "WEB"; }
}