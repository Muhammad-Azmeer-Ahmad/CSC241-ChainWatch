package com.chainwatch.parser;

import com.chainwatch.model.LogEvent;
import java.util.ArrayList;
import java.util.List;

public class ParseResult {
    private final List<LogEvent> events = new ArrayList<>();
    private final List<Integer> skippedLines = new ArrayList<>();

    public void addEvent(LogEvent event) { events.add(event); }
    public void addSkippedLine(int lineNumber) { skippedLines.add(lineNumber); }

    public List<LogEvent> getEvents() { return events; }
    public List<Integer> getSkippedLines() { return skippedLines; }
}