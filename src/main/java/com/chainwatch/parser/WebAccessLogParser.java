package com.chainwatch.parser;

import com.chainwatch.model.LogEvent;
import com.chainwatch.model.WebAccessLogEvent;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class WebAccessLogParser implements LogParser {
    private static final Pattern WEB_PATTERN = Pattern.compile(
            "^(\\d{1,3}(?:\\.\\d{1,3}){3})(?:\\s+-\\s+-)?\\s+\\[(\\d{2}/[A-Z][a-z]{2}/\\d{4}:\\d{2}:\\d{2}:\\d{2})(?:\\s+[+-]\\d{4})?]\\s+\"([A-Z]+)\\s+(.+?)(?:\\s+HTTP/\\d\\.\\d)?\"\\s+(\\d{3})(?:\\s+\\d+)?.*$"
    );

    private static final DateTimeFormatter DATE_FORMATTER =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss", Locale.ENGLISH);

    @Override
    public LogEvent parse(String line, int lineNumber) throws InvalidLogFormatException {
        Matcher matcher = WEB_PATTERN.matcher(line.trim());
        if (!matcher.matches()) {
            throw new InvalidLogFormatException("Invalid WEB log format at line " + lineNumber);
        }

        String sourceIp = matcher.group(1);
        String datePart = matcher.group(2);
        String method = matcher.group(3);
        String url = matcher.group(4);
        int statusCode;

        try {
            statusCode = Integer.parseInt(matcher.group(5));
        } catch (NumberFormatException e) {
            throw new InvalidLogFormatException("Invalid status code at line " + lineNumber, e);
        }

        LocalDateTime timestamp;
        try {
            timestamp = LocalDateTime.parse(datePart, DATE_FORMATTER);
        } catch (DateTimeParseException e) {
            throw new InvalidLogFormatException("Invalid timestamp at line " + lineNumber, e);
        }

        return new WebAccessLogEvent(timestamp, sourceIp, line, lineNumber, method, url, statusCode);
    }
}