package com.chainwatch.service;

import com.chainwatch.model.Incident;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;

public class ReportExporter {
    // STUB: writes a simple line per incident, extend later
    public void export(List<Incident> incidents, File file, String format) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (Incident i : incidents) {
            sb.append(i.getSourceIp()).append(",")
                    .append(i.getSeverity()).append(",")
                    .append(i.getStatus()).append("\n");
        }
        Files.writeString(file.toPath(), sb.toString());
    }
}