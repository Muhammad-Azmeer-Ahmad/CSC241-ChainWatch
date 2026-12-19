package com.chainwatch.parser;

import com.chainwatch.model.AuthLogEvent;
import com.chainwatch.model.LogEvent;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AuthLogParser implements LogParser {
    private static final Pattern AUTH_PATTERN = Pattern.compile(
            "^([A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+\\S+\\s+sshd(?:\\[\\d+])?:\\s+(Failed|Accepted)\\s+password\\s+for\\s+(?:invalid\\s+user\\s+)?(\\S+)\\s+from\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})\\s+port\\s+\\d+.*$"
    );

    private static final DateTimeFormatter DATE_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy MMM d HH:mm:ss", Locale.ENGLISH);

    @Override
    public LogEvent parse(String line, int lineNumber) throws InvalidLogFormatException {
        Matcher matcher = AUTH_PATTERN.matcher(line.trim());
        if (!matcher.matches()) {
            throw new InvalidLogFormatException("Invalid AUTH log format at line " + lineNumber);
        }

        String datePart = matcher.group(1).replaceAll("\\s+", " ");
        String action = matcher.group(2);
        String username = matcher.group(3);
        String sourceIp = matcher.group(4);

        boolean success;
        if ("Accepted".equals(action)) {
            success = true;
        } else {
            success = false;
        }

        LocalDateTime timestamp;
        try {
            int currentYear = LocalDate.now().getYear();
            timestamp = LocalDateTime.parse(currentYear + " " + datePart, DATE_FORMATTER);
        } catch (DateTimeParseException e) {
            throw new InvalidLogFormatException("Invalid timestamp at line " + lineNumber, e);
        }

        return new AuthLogEvent(timestamp, sourceIp, line, lineNumber, username, success);
    }
}