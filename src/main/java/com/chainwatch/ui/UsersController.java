package com.chainwatch.ui;

import com.chainwatch.model.User;
import com.chainwatch.service.UserManager;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.ComboBox;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

public class UsersController {

    @FXML private TableView<User> userTable;
    @FXML private TableColumn<User, String> usernameCol;
    @FXML private TableColumn<User, String> roleCol;
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private ComboBox<String> roleBox;

    private final UserManager userManager = new UserManager();
    private String currentUsername;

    @FXML
    private void initialize() {
        usernameCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getUsername()));
        roleCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getRole()));
        roleBox.setItems(FXCollections.observableArrayList("ADMIN", "ANALYST"));
        roleBox.setValue("ANALYST");
        refresh();
    }

    public void setCurrentUsername(String username) {
        this.currentUsername = username;
    }

    @FXML
    private void onAdd() {
        try {
            String username = usernameField.getText().trim();
            String password = passwordField.getText();
            String role = roleBox.getValue();
            if (username.isEmpty() || password.isEmpty() || role == null) {
                showError("Missing information", "Enter a username, a password and a role.");
                return;
            }
            userManager.addUser(username, password, role);
            usernameField.clear();
            passwordField.clear();
            refresh();
        } catch (Exception e) {
            showError("Could not add user", e.getMessage());
        }
    }

    @FXML
    private void onRemove() {
        try {
            User selected = userTable.getSelectionModel().getSelectedItem();
            if (selected == null) {
                showError("No user selected", "Select a user in the table first.");
                return;
            }
            if (selected.getUsername().equals(currentUsername)) {
                showError("Not allowed", "You cannot remove the account you are logged in with.");
                return;
            }
            userManager.removeUser(selected.getUsername());
            refresh();
        } catch (Exception e) {
            showError("Could not remove user", e.getMessage());
        }
    }

    @FXML
    private void onClose() {
        try {
            ((Stage) userTable.getScene().getWindow()).close();
        } catch (Exception e) {
            showError("Could not close the window", e.getMessage());
        }
    }

    private void refresh() {
        try {
            userTable.getItems().setAll(userManager.getAllUsers());
        } catch (Exception e) {
            showError("Could not load users", e.getMessage());
        }
    }

    private void showError(String title, String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle(title);
        alert.setHeaderText(title);
        alert.setContentText(message == null ? "Something went wrong." : message);
        alert.showAndWait();
    }
}