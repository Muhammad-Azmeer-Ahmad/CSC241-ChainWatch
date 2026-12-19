package com.chainwatch.service;

import com.chainwatch.model.AuthLogEvent;
import com.chainwatch.model.LogType;
import com.chainwatch.parser.ParseResult;
import java.io.File;
import java.io.IOException;
import java.time.LocalDateTime;

public class LogImporter {
    // STUB: replace with real parsing later
    public ParseResult importFile(File file, LogType type) throws IOException {
        ParseResult result = new ParseResult();
        result.addEvent(new AuthLogEvent(LocalDateTime.now(), "203.0.113.45",
                "Failed password for admin from 203.0.113.45", 1, "admin", false));
        result.addSkippedLine(7);
        return result;
    }
}