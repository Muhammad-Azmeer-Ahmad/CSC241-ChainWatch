package com.chainwatch;

import com.chainwatch.model.AuthLogEvent;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.LogType;
import com.chainwatch.model.WebAccessLogEvent;
import com.chainwatch.parser.ParseResult;
import com.chainwatch.service.LogImporter;

import java.io.File;
import java.io.IOException;
import java.util.List;

public class ConsoleTest {
    public static void main(String[] args) {
        File dir = new File("sample-logs");
        File[] files = dir.listFiles();
        if (files == null || files.length == 0) {
            System.out.println("No files found in sample-logs/");
            return;
        }

        LogImporter importer = new LogImporter();

        for (File file : files) {
            if (!file.isFile()) {
                continue;
            }

            LogType type;
            if (file.getName().toLowerCase().startsWith("auth")) {
                type = LogType.AUTH;
            } else {
                type = LogType.WEB;
            }

            try {
                ParseResult result = importer.importFile(file, type);
                List<LogEvent> events = result.getEvents();

                System.out.println("=== " + file.getName() + " (" + type + ") ===");
                System.out.println("Events parsed: " + events.size());
                System.out.println("Skipped lines: " + result.getSkippedLines());

                int limit = Math.min(2, events.size());
                for (int i = 0; i < limit; i++) {
                    LogEvent e = events.get(i);
                    if (e instanceof AuthLogEvent auth) {
                        System.out.println("  [" + (i + 1) + "] " + auth.getTimestamp()
                                + " | IP=" + auth.getSourceIp()
                                + " | user=" + auth.getUsername()
                                + " | success=" + auth.isSuccess());
                    } else if (e instanceof WebAccessLogEvent web) {
                        System.out.println("  [" + (i + 1) + "] " + web.getTimestamp()
                                + " | IP=" + web.getSourceIp()
                                + " | " + web.getMethod() + " " + web.getUrl()
                                + " | status=" + web.getStatusCode());
                    }
                }
                System.out.println();
            } catch (IOException e) {
                System.out.println("Error reading " + file.getName() + ": " + e.getMessage());
            }
        }
    }
}
