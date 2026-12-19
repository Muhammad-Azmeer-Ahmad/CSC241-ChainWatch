package com.chainwatch.service;

import com.chainwatch.model.Alert;
import com.chainwatch.model.Incident;
import com.chainwatch.model.LogEvent;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

public class ReportExporter {
    private static final DateTimeFormatter TIMESTAMP_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public void export(List<Incident> incidents, File file, String format) throws IOException {
        if (incidents == null || incidents.isEmpty()) {
            throw new IllegalArgumentException("Incident list must not be empty.");
        }
        if (format == null || format.isBlank()) {
            throw new IllegalArgumentException("Export format must not be empty.");
        }

        String normalizedFormat = format.trim().toUpperCase();
        if (!"TXT".equals(normalizedFormat) && !"CSV".equals(normalizedFormat)) {
            throw new IllegalArgumentException("Unsupported export format: " + format);
        }

        if (file == null) {
            throw new IllegalArgumentException("Output file must not be null.");
        }

        File parent = file.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }

        try (BufferedWriter writer = Files.newBufferedWriter(file.toPath(), StandardCharsets.UTF_8)) {
            if ("TXT".equals(normalizedFormat)) {
                writeTxt(incidents, writer);
            } else {
                writeCsv(incidents, writer);
            }
        }
    }

    private void writeTxt(List<Incident> incidents, BufferedWriter writer) throws IOException {
        String generatedAt = LocalDateTime.now().format(TIMESTAMP_FORMAT);
        writer.write("=== ChainWatch Incident Report ===");
        writer.newLine();
        writer.write("Generated: " + generatedAt);
        writer.newLine();
        writer.write("Total Incidents: " + incidents.size());
        writer.newLine();
        writer.newLine();

        for (Incident incident : incidents) {
            writer.write("----------------------------------------");
            writer.newLine();
            writer.write("IP: " + incident.getSourceIp());
            writer.newLine();
            writer.write("Severity: " + incident.getSeverity());
            writer.newLine();
            writer.write("Risk Score: " + incident.getRiskScore());
            writer.newLine();
            writer.write("Status: " + incident.getStatus());
            writer.newLine();
            writer.write("Alerts:");
            writer.newLine();

            for (Alert alert : incident.getAlerts()) {
                writer.write("  - Rule: " + alert.getRuleName()
                        + " | Threshold: " + alert.getThreshold()
                        + " | Window (s): " + alert.getWindowSeconds());
                writer.newLine();
                writer.write("    Evidence:");
                writer.newLine();

                for (LogEvent event : alert.getEvidence()) {
                    writer.write("      [Line " + event.getLineNumber() + "] " + event.getRawLine());
                    writer.newLine();
                }
            }
            writer.newLine();
        }
    }

    private void writeCsv(List<Incident> incidents, BufferedWriter writer) throws IOException {
        writer.write("ip,severity,riskScore,status,rule,threshold,windowSeconds,evidenceLineNumbers");
        writer.newLine();

        for (Incident incident : incidents) {
            for (Alert alert : incident.getAlerts()) {
                StringBuilder lineNumbers = new StringBuilder();
                List<LogEvent> evidence = alert.getEvidence();
                for (int i = 0; i < evidence.size(); i++) {
                    if (i > 0) {
                        lineNumbers.append(";");
                    }
                    lineNumbers.append(evidence.get(i).getLineNumber());
                }

                String row = escapeCsv(incident.getSourceIp()) + ","
                        + escapeCsv(String.valueOf(incident.getSeverity())) + ","
                        + escapeCsv(String.valueOf(incident.getRiskScore())) + ","
                        + escapeCsv(String.valueOf(incident.getStatus())) + ","
                        + escapeCsv(alert.getRuleName()) + ","
                        + escapeCsv(String.valueOf(alert.getThreshold())) + ","
                        + escapeCsv(String.valueOf(alert.getWindowSeconds())) + ","
                        + escapeCsv(lineNumbers.toString());

                writer.write(row);
                writer.newLine();
            }
        }
    }

    private String escapeCsv(String value) {
        if (value == null) {
            return "";
        }
        boolean needsQuotes = value.contains(",")
                || value.contains("\"")
                || value.contains("\n")
                || value.contains("\r");
        if (needsQuotes) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }
}