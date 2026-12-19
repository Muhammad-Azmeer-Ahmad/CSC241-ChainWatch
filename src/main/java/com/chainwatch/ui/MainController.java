package com.chainwatch.ui;

import com.chainwatch.model.*;
import com.chainwatch.parser.*;
import com.chainwatch.service.*;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import javafx.scene.control.Alert;

public class MainController {

    @FXML private Button importButton;
    @FXML private ComboBox<LogType> logTypeBox;
    @FXML private Button exportButton;
    @FXML private Button manageUsersButton;
    @FXML private Button clearSessionButton;
    @FXML private Label userLabel;
    @FXML private Button logoutButton;

    @FXML private TableView<Incident> incidentTable;
    @FXML private TableColumn<Incident, String> ipCol;
    @FXML private TableColumn<Incident, String> severityCol;
    @FXML private TableColumn<Incident, Number> riskCol;
    @FXML private TableColumn<Incident, String> statusCol;
    @FXML private TableColumn<Incident, Number> alertCountCol;
    @FXML private Button investigatingButton;
    @FXML private Button closedButton;
    @FXML private ListView<com.chainwatch.model.Alert> alertList;
    @FXML private TextArea evidenceArea;

    @FXML private Label statusLabel;

    private final LogImporter logImporter = new LogImporter();
    private final IncidentManager incidentManager = new IncidentManager();
    private final ReportExporter reportExporter = new ReportExporter();

    private final ObservableList<LogEvent> allEvents = FXCollections.observableArrayList();
    private final ObservableList<Incident> incidents = FXCollections.observableArrayList();
    private User user;

    @FXML
    private void initialize() {
        logTypeBox.setItems(FXCollections.observableArrayList(LogType.values()));

        ipCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        severityCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSeverity().toString()));
        riskCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getRiskScore()));
        statusCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getStatus().toString()));
        alertCountCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getAlerts().size()));

        severityCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("sev-critical", "sev-high", "sev-medium", "sev-low");
                if (empty || item == null) {
                    setText(null);
                    return;
                }
                setText(item);
                getStyleClass().add("sev-" + item.toLowerCase());
            }
        });

        incidentTable.setItems(incidents);
        incidentTable.getSelectionModel().selectedItemProperty().addListener((obs, old, sel) -> {
            boolean none = sel == null;
            investigatingButton.setDisable(none);
            closedButton.setDisable(none);
        });
        investigatingButton.setDisable(true);
        closedButton.setDisable(true);
        exportButton.setDisable(true);
        alertList.setCellFactory(lv -> new ListCell<>() {
            @Override
            protected void updateItem(com.chainwatch.model.Alert item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null
                        : item.getRuleName() + " (" + item.getEvidence().size() + " evidence)");
            }
        });
        incidentTable.getSelectionModel().selectedItemProperty().addListener((obs, old, sel) -> showAlerts(sel));
        alertList.getSelectionModel().selectedItemProperty().addListener((obs, old, sel) -> showEvidence(sel));
        statusLabel.setText("Choose a log type and import a log file.");
    }

    public void setUser(User user) {
        this.user = user;
        userLabel.setText(user.getUsername() + " (" + user.getRole() + ")");
        if (!user.canManageUsers()) {
            manageUsersButton.setVisible(false);
            manageUsersButton.setManaged(false);
        }
        try {
            showIncidents(incidentManager.loadSaved());
            statusLabel.setText("Loaded " + incidents.size() + " saved incidents.");
        } catch (Exception e) {
            showError("Could not load saved incidents", e.getMessage());
        }
    }

    @FXML
    private void onImport() {
        try {
            LogType type = logTypeBox.getValue();
            if (type == null) {
                showWarning("No log type", "Choose AUTH or WEB before importing.");
                return;
            }
            FileChooser chooser = new FileChooser();
            chooser.setTitle("Import log file");
            chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Log files", "*.log", "*.txt"));
            File file = chooser.showOpenDialog(importButton.getScene().getWindow());
            if (file == null) {
                return;
            }

            ParseResult result = logImporter.importFile(file, type);
            allEvents.addAll(result.getEvents());
            List<Incident> found = incidentManager.analyze(new ArrayList<>(allEvents));
            showIncidents(found);

            statusLabel.setText("Loaded " + result.getEvents().size() + " events, skipped "
                    + result.getErrors().size() + " lines, " + found.size()
                    + " incidents. Integrity: " + result.getIntegrityStatus());

            if (!result.getErrors().isEmpty()) {
                String lines = String.join("\n", result.getErrors());
                showInfo("Skipped lines", "These lines could not be read:\n" + lines);
            }

            if ("MODIFIED".equals(result.getIntegrityStatus())) {
                showWarning("File modified", "This file has changed since it was last imported.");
            }
            if (found.isEmpty()) {
                showInfo("Analysis", "No suspicious activity found");
            }
        } catch (Exception e) {
            showError("Import failed", e.getMessage());
        }
    }

    @FXML
    private void onClearSession() {
        try {
            allEvents.clear();
            incidents.clear();
            alertList.getItems().clear();
            evidenceArea.clear();
            exportButton.setDisable(true);
            statusLabel.setText("Session cleared. Saved incidents are still in the database.");
        } catch (Exception e) {
            showError("Clear failed", e.getMessage());
        }
    }

    @FXML
    private void onMarkInvestigating() {
        changeStatus(IncidentStatus.INVESTIGATING);
    }

    @FXML
    private void onMarkClosed() {
        changeStatus(IncidentStatus.CLOSED);
    }

    private void changeStatus(IncidentStatus status) {
        try {
            Incident selected = incidentTable.getSelectionModel().getSelectedItem();
            if (selected == null) {
                return;
            }
            incidentManager.updateStatus(selected, status);
            incidentTable.refresh();
        } catch (Exception e) {
            showError("Could not update status", e.getMessage());
        }
    }

    @FXML
    private void onLogout() {
        try {
            Stage stage = (Stage) logoutButton.getScene().getWindow();
            double w = logoutButton.getScene().getWidth();
            double h = logoutButton.getScene().getHeight();
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/chainwatch/ui/login.fxml"));
            Parent root = loader.load();
            Scene scene = new Scene(root, w, h);
            scene.getStylesheets().add(getClass().getResource("/com/chainwatch/ui/styles.css").toExternalForm());
            stage.setScene(scene);
        } catch (Exception e) {
            showError("Logout failed", e.getMessage());
        }
    }

    @FXML
    private void onExport() {
        try {
            if (incidents.isEmpty()) {
                return;
            }
            FileChooser chooser = new FileChooser();
            chooser.setTitle("Export report");
            FileChooser.ExtensionFilter txt = new FileChooser.ExtensionFilter("Text report (*.txt)", "*.txt");
            FileChooser.ExtensionFilter csv = new FileChooser.ExtensionFilter("CSV report (*.csv)", "*.csv");
            chooser.getExtensionFilters().addAll(txt, csv);
            File file = chooser.showSaveDialog(exportButton.getScene().getWindow());
            if (file == null) {
                return;
            }
            String format = chooser.getSelectedExtensionFilter() == csv ? "CSV" : "TXT";
            reportExporter.export(new ArrayList<>(incidents), file, format);
            statusLabel.setText("Saved to " + file.getAbsolutePath());
        } catch (Exception e) {
            showError("Export failed", e.getMessage());
        }
    }

    private void showAlerts(Incident incident) {
        evidenceArea.clear();
        if (incident == null) {
            alertList.getItems().clear();
            return;
        }
        alertList.getItems().setAll(incident.getAlerts());
    }

    private void showEvidence(com.chainwatch.model.Alert alert) {
        if (alert == null) {
            evidenceArea.clear();
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Rule: ").append(alert.getRuleName()).append("\n");
        sb.append("Threshold: ").append(alert.getThreshold()).append("\n");
        sb.append("Window: ").append(alert.getWindowSeconds()).append(" seconds\n\n");
        for (LogEvent e : alert.getEvidence()) {
            sb.append("[").append(e.getType()).append("] line ")
                    .append(e.getLineNumber()).append(": ")
                    .append(e.getRawLine()).append("\n");
        }
        evidenceArea.setText(sb.toString());
    }

    private void showIncidents(List<Incident> list) {
        incidents.setAll(list);
        exportButton.setDisable(incidents.isEmpty());
    }

    private void showError(String title, String message) {
        show(Alert.AlertType.ERROR, title, message);
    }

    private void showWarning(String title, String message) {
        show(Alert.AlertType.WARNING, title, message);
    }

    private void showInfo(String title, String message) {
        show(Alert.AlertType.INFORMATION, title, message);
    }

    private void show(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type);
        alert.setTitle(title);
        alert.setHeaderText(title);
        alert.setContentText(message == null ? "Something went wrong." : message);
        alert.showAndWait();
    }
}