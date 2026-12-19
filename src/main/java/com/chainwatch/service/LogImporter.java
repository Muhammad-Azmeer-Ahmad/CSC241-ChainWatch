package com.chainwatch.service;

import com.chainwatch.model.LogEvent;
import com.chainwatch.model.LogType;
import com.chainwatch.parser.AuthLogParser;
import com.chainwatch.parser.InvalidLogFormatException;
import com.chainwatch.parser.LogParser;
import com.chainwatch.parser.ParseResult;
import com.chainwatch.parser.WebAccessLogParser;
import com.chainwatch.util.IntegrityChecker;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public class LogImporter {
    private final AuthLogParser authParser;
    private final WebAccessLogParser webParser;
    private final DatabaseManager db;

    public LogImporter() {
        this(new DatabaseManager());
    }

    public LogImporter(DatabaseManager db) {
        this.authParser = new AuthLogParser();
        this.webParser = new WebAccessLogParser();
        this.db = db;
    }

    public ParseResult importFile(File file, LogType type) throws IOException {
        if (file == null || !file.exists() || !file.isFile()) {
            throw new IOException("Log file does not exist: " + file);
        }
        if (type == null) {
            throw new IllegalArgumentException("LogType must not be null.");
        }

        LogParser parser;
        if (type == LogType.AUTH) {
            parser = authParser;
        } else {
            parser = webParser;
        }

        ParseResult result = new ParseResult();
        int lineNumber = 0;

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
            String line = reader.readLine();
            while (line != null) {
                lineNumber++;
                String trimmed = line.trim();
                if (!trimmed.isEmpty()) {
                    try {
                        LogEvent event = parser.parse(trimmed, lineNumber);
                        if (event != null) {
                            result.addEvent(event);
                        }
                    } catch (InvalidLogFormatException e) {
                        result.addError("Line " + lineNumber + ": " + e.getMessage());
                    }
                }
                line = reader.readLine();
            }
        }

        String absolutePath = file.getAbsolutePath();
        String currentHash = IntegrityChecker.sha256(file);
        String storedHash = db.getStoredHash(absolutePath);

        String integrityStatus;
        if (storedHash == null) {
            integrityStatus = "NEW";
        } else if (storedHash.equals(currentHash)) {
            integrityStatus = "UNCHANGED";
        } else {
            integrityStatus = "MODIFIED";
        }

        result.setFileHash(currentHash);
        result.setIntegrityStatus(integrityStatus);
        db.saveHash(absolutePath, currentHash);

        return result;
    }
}