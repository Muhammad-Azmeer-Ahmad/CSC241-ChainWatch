package com.chainwatch.ui;

import com.chainwatch.model.Incident;
import com.chainwatch.model.LogEvent;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

public class ChartBuilder {

    private static final DateTimeFormatter LABEL_FORMAT = DateTimeFormatter.ofPattern("HH:mm");

    public BarChart<String, Number> buildBarChart(List<Incident> incidents) {
        CategoryAxis xAxis = new CategoryAxis();
        xAxis.setLabel("Source IP");
        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Alert count");
        yAxis.setMinorTickVisible(false);
        yAxis.setTickUnit(1);

        BarChart<String, Number> chart = new BarChart<>(xAxis, yAxis);
        chart.setTitle("Attacks per IP");
        chart.setLegendVisible(false);
        chart.setAnimated(false);

        XYChart.Series<String, Number> series = new XYChart.Series<>();
        if (incidents != null) {
            for (Incident incident : incidents) {
                series.getData().add(new XYChart.Data<>(incident.getSourceIp(), incident.getAlerts().size()));
            }
        }
        chart.getData().add(series);
        return chart;
    }

    public LineChart<String, Number> buildLineChart(List<Incident> incidents) {
        CategoryAxis xAxis = new CategoryAxis();
        xAxis.setLabel("Time (HH:mm)");
        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Alerts");
        yAxis.setMinorTickVisible(false);
        yAxis.setTickUnit(1);

        LineChart<String, Number> chart = new LineChart<>(xAxis, yAxis);
        chart.setTitle("Attacks over time");
        chart.setLegendVisible(false);
        chart.setAnimated(false);

        Map<LocalDateTime, Integer> perMinute = new TreeMap<>();
        if (incidents != null) {
            for (Incident incident : incidents) {
                for (com.chainwatch.model.Alert alert : incident.getAlerts()) {
                    if (alert.getEvidence().isEmpty()) {
                        continue;
                    }
                    LogEvent first = alert.getEvidence().get(0);
                    LocalDateTime minute = first.getTimestamp().truncatedTo(ChronoUnit.MINUTES);
                    perMinute.merge(minute, 1, Integer::sum);
                }
            }
        }

        XYChart.Series<String, Number> series = new XYChart.Series<>();
        for (Map.Entry<LocalDateTime, Integer> entry : perMinute.entrySet()) {
            series.getData().add(new XYChart.Data<>(entry.getKey().format(LABEL_FORMAT), entry.getValue()));
        }
        chart.getData().add(series);
        return chart;
    }
}