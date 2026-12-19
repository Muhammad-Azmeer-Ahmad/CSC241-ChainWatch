package com.chainwatch.ui;

import com.chainwatch.model.User;
import com.chainwatch.service.UserManager;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

import java.io.IOException;
import java.net.URL;

public class LoginController {
    private final UserManager userManager = new UserManager();

    @FXML
    private TextField usernameField;

    @FXML
    private PasswordField passwordField;

    @FXML
    private Label errorLabel;

    @FXML
    private void handleLogin() {
        String username = usernameField.getText().trim();
        String password = passwordField.getText();

        if (username.isEmpty() || password.isEmpty()) {
            errorLabel.setText("Enter both username and password");
            return;
        }

        User user = userManager.login(username, password);
        if (user == null) {
            errorLabel.setText("Wrong username or password");
            passwordField.clear();
            return;
        }

        errorLabel.setText("");
        openMainView(user);
    }

    private void openMainView(User user) {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/chainwatch/ui/main.fxml"));
            Parent root = loader.load();

            MainController mainController = loader.getController();
            mainController.setUser(user);

            Stage stage = (Stage) usernameField.getScene().getWindow();
            Scene scene = new Scene(root, stage.getScene().getWidth(), stage.getScene().getHeight());
            URL cssUrl = getClass().getResource("/com/chainwatch/ui/styles.css");
            if (cssUrl != null) {
                scene.getStylesheets().add(cssUrl.toExternalForm());
            }
            stage.setScene(scene);
        } catch (IOException e) {
            showError("Navigation Error", "Could not load the main screen.");
        }
    }

    private void showError(String title, String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}