package com.chainwatch.parser;

import com.chainwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.List;

public class ParseResult {
    private final List<LogEvent> events;
    private final List<String> errors;
    private final List<Integer> skippedLines;
    private String fileHash;
    private String integrityStatus;

    public ParseResult() {
        this.events = new ArrayList<>();
        this.errors = new ArrayList<>();
        this.skippedLines = new ArrayList<>();
    }

    public ParseResult(List<LogEvent> events, List<String> errors) {
        this.events = new ArrayList<>();
        this.errors = new ArrayList<>();
        this.skippedLines = new ArrayList<>();
        if (events != null) {
            this.events.addAll(events);
        }
        if (errors != null) {
            this.errors.addAll(errors);
        }
    }

    public void addEvent(LogEvent event) {
        if (event != null) {
            this.events.add(event);
        }
    }

    public void addError(String error) {
        if (error != null) {
            this.errors.add(error);
        }
    }

    public void addSkippedLine(int lineNumber) {
        this.skippedLines.add(lineNumber);
    }

    public List<LogEvent> getEvents() {
        return events;
    }

    public List<String> getErrors() {
        return errors;
    }

    public List<Integer> getSkippedLines() {
        return skippedLines;
    }

    public String getFileHash() {
        return fileHash;
    }

    public void setFileHash(String fileHash) {
        this.fileHash = fileHash;
    }

    public String getIntegrityStatus() {
        return integrityStatus;
    }

    public void setIntegrityStatus(String integrityStatus) {
        this.integrityStatus = integrityStatus;
    }
}