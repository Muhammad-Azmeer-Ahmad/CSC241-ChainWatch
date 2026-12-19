package com.chainwatch.parser;

import com.chainwatch.model.LogEvent;

public interface LogParser {
    LogEvent parse(String line, int lineNumber) throws InvalidLogFormatException;
}