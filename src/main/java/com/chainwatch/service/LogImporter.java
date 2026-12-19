package com.chainwatch.service;

import com.chainwatch.model.LogEvent;
import com.chainwatch.model.LogType;
import com.chainwatch.parser.AuthLogParser;
import com.chainwatch.parser.InvalidLogFormatException;
import com.chainwatch.parser.LogParser;
import com.chainwatch.parser.ParseResult;
import com.chainwatch.parser.WebAccessLogParser;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class LogImporter {
    public ParseResult importFile(File file, LogType type) throws IOException {
        LogParser parser;
        if (type == LogType.AUTH) {
            parser = new AuthLogParser();
        } else {
            parser = new WebAccessLogParser();
        }

        ParseResult result = new ParseResult();
        try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
            String line;
            int lineNumber = 0;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                if (line.trim().isEmpty()) {
                    continue;
                }
                try {
                    LogEvent event = parser.parse(line, lineNumber);
                    result.addEvent(event);
                } catch (InvalidLogFormatException e) {
                    result.addSkippedLine(lineNumber);
                }
            }
        }
        return result;
    }
}