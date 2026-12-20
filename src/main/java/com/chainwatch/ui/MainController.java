// src/main/java/com/chainwatch/ui/MainController.java
package com.chainwatch.ui;

import com.chainwatch.model.*;
import com.chainwatch.parser.*;
import com.chainwatch.service.*;
import javafx.application.Platform;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.control.Alert;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyCodeCombination;
import javafx.scene.input.KeyCombination;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.io.File;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.prefs.Preferences;

public class MainController {

    @FXML private VBox sidebar;
    @FXML private Button sidebarToggle;
    @FXML private Button importButton;
    @FXML private ComboBox<LogType> logTypeBox;
    @FXML private Button exportButton;
    @FXML private Label adminSectionLabel;
    @FXML private Button manageUsersButton;
    @FXML private Button clearSessionButton;
    @FXML private Button themeToggle;
    @FXML private Label userInitial;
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
    @FXML private TextField ipFilterField;
    @FXML private ComboBox<String> typeFilterBox;
    @FXML private DatePicker fromDate;
    @FXML private DatePicker toDate;
    @FXML private TableView<LogEvent> eventTable;
    @FXML private TableColumn<LogEvent, String> timeCol;
    @FXML private TableColumn<LogEvent, String> evIpCol;
    @FXML private TableColumn<LogEvent, String> typeCol;
    @FXML private TableColumn<LogEvent, String> rawCol;
    @FXML private ListView<com.chainwatch.model.Alert> alertList;
    @FXML private TextArea evidenceArea;
    @FXML private VBox chartsBox;

    @FXML private Label statusLabel;

    private final LogImporter logImporter = new LogImporter();
    private final IncidentManager incidentManager = new IncidentManager();
    private final ReportExporter reportExporter = new ReportExporter();
    private final ChartBuilder chartBuilder = new ChartBuilder();

    private final ObservableList<LogEvent> allEvents = FXCollections.observableArrayList();
    private final FilteredList<LogEvent> filteredEvents = new FilteredList<>(allEvents, e -> true);
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private final ObservableList<Incident> incidents = FXCollections.observableArrayList();

    private static final String PREF_SIDEBAR_OPEN = "sidebarOpen";
    private final Preferences prefs = Preferences.userNodeForPackage(MainController.class);
    private boolean sidebarAcceleratorRegistered = false;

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
        typeFilterBox.setItems(FXCollections.observableArrayList("All", "AUTH", "WEB"));
        typeFilterBox.setValue("All");

        timeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getTimestamp().format(TIME_FORMAT)));
        evIpCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        typeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getType()));
        rawCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getRawLine()));
        eventTable.setItems(filteredEvents);
        importButton.setTooltip(new Tooltip("Import a log file (choose AUTH or WEB first)"));
        logTypeBox.setTooltip(new Tooltip("Type of the log file you are about to import"));
        exportButton.setTooltip(new Tooltip("Save the incidents as a TXT or CSV report"));
        manageUsersButton.setTooltip(new Tooltip("Add or remove users (admin only)"));
        clearSessionButton.setTooltip(new Tooltip("Clear imported events. Saved incidents stay in the database"));
        logoutButton.setTooltip(new Tooltip("Return to the login screen"));

        boolean sidebarOpen = prefs.getBoolean(PREF_SIDEBAR_OPEN, true);
        applySidebarVisibility(sidebarOpen);

        if (themeToggle != null) {
            updateThemeToggleLabel();
            themeToggle.setOnAction(e -> onToggleTheme());
        }

        statusLabel.setText("Choose a log type and import a log file.");
    }

    public void setUser(User user) {
        this.user = user;
        userLabel.setText(user.getUsername() + " (" + user.getRole() + ")");
        userInitial.setText(user.getUsername().substring(0, 1).toUpperCase());
        if (!user.canManageUsers()) {
            adminSectionLabel.setVisible(false);
            adminSectionLabel.setManaged(false);
            manageUsersButton.setVisible(false);
            manageUsersButton.setManaged(false);
        }
        updateThemeToggleLabel();
        registerSidebarShortcut();
        try {
            showIncidents(incidentManager.loadSaved());
            statusLabel.setText("Loaded " + incidents.size() + " saved incidents.");
        } catch (Exception e) {
            showError("Could not load saved incidents", e.getMessage());
        }
    }

    private void onToggleTheme() {
        ThemeManager.setDark(!ThemeManager.isDark());
        updateThemeToggleLabel();
        if (themeToggle != null && themeToggle.getScene() != null) {
            ThemeManager.apply(themeToggle.getScene());
        }
    }

    private void updateThemeToggleLabel() {
        if (themeToggle != null) {
            themeToggle.setText(ThemeManager.isDark() ? "Light mode" : "Dark mode");
        }
    }

    @FXML
    private void onToggleSidebar() {
        boolean nextVisible = !sidebar.isVisible();
        applySidebarVisibility(nextVisible);
        prefs.putBoolean(PREF_SIDEBAR_OPEN, nextVisible);
    }

    private void applySidebarVisibility(boolean visible) {
        sidebar.setVisible(visible);
        sidebar.setManaged(visible);
    }

    private void registerSidebarShortcut() {
        if (sidebarAcceleratorRegistered || sidebarToggle == null) {
            return;
        }
        Platform.runLater(() -> {
            if (sidebarAcceleratorRegistered) {
                return;
            }
            Scene scene = sidebarToggle.getScene();
            if (scene != null) {
                KeyCombination ctrlB = new KeyCodeCombination(KeyCode.B, KeyCombination.CONTROL_DOWN);
                scene.getAccelerators().put(ctrlB, this::onToggleSidebar);
                sidebarAcceleratorRegistered = true;
            }
        });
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
            refreshCharts();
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
            ThemeManager.apply(scene);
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

    @FXML
    private void onApplyFilter() {
        try {
            String ip = ipFilterField.getText().trim().toLowerCase();
            String type = typeFilterBox.getValue();
            LocalDate from = fromDate.getValue();
            LocalDate to = toDate.getValue();

            if (from != null && to != null && from.isAfter(to)) {
                showWarning("Invalid dates", "The From date must not be after the To date.");
                return;
            }

            filteredEvents.setPredicate(e -> {
                if (!ip.isEmpty() && !e.getSourceIp().toLowerCase().contains(ip)) {
                    return false;
                }
                if (type != null && !type.equals("All") && !type.equals(e.getType())) {
                    return false;
                }
                LocalDate day = e.getTimestamp().toLocalDate();
                if (from != null && day.isBefore(from)) {
                    return false;
                }
                if (to != null && day.isAfter(to)) {
                    return false;
                }
                return true;
            });
            showEventCount();
        } catch (Exception e) {
            showError("Filter failed", e.getMessage());
        }
    }

    @FXML
    private void onClearFilter() {
        try {
            ipFilterField.clear();
            typeFilterBox.setValue("All");
            fromDate.setValue(null);
            toDate.setValue(null);
            filteredEvents.setPredicate(e -> true);
            showEventCount();
        } catch (Exception e) {
            showError("Clear filter failed", e.getMessage());
        }
    }

    private void showEventCount() {
        statusLabel.setText("Showing " + filteredEvents.size() + " of " + allEvents.size() + " events");
    }

    private void refreshCharts() {
        try {
            javafx.scene.chart.BarChart<String, Number> bar = chartBuilder.buildBarChart(new ArrayList<>(incidents));
            javafx.scene.chart.LineChart<String, Number> line = chartBuilder.buildLineChart(new ArrayList<>(incidents));
            VBox.setVgrow(bar, Priority.ALWAYS);
            VBox.setVgrow(line, Priority.ALWAYS);
            chartsBox.getChildren().setAll(bar, line);
        } catch (Exception e) {
            showError("Could not draw charts", e.getMessage());
        }
    }

    @FXML
    private void onManageUsers() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/chainwatch/ui/users.fxml"));
            Parent root = loader.load();
            UsersController controller = loader.getController();
            controller.setCurrentUsername(user.getUsername());

            Scene scene = new Scene(root);
            ThemeManager.apply(scene);
            Stage dialog = new Stage();
            dialog.setTitle("Manage Users");
            dialog.initModality(Modality.APPLICATION_MODAL);
            dialog.initOwner(manageUsersButton.getScene().getWindow());
            dialog.setScene(scene);
            dialog.showAndWait();
        } catch (Exception e) {
            showError("Could not open Manage Users", e.getMessage());
        }
    }

    private void showIncidents(List<Incident> list) {
        incidents.setAll(list);
        exportButton.setDisable(incidents.isEmpty());
        refreshCharts();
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
        ThemeManager.applyToDialog(alert.getDialogPane());
        alert.showAndWait();
    }
}