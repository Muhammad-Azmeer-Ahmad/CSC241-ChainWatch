package com.chainwatch;

import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

import java.io.IOException;
import java.net.URL;

public class ChainWatchApp extends Application {
    @Override
    public void start(Stage primaryStage) throws IOException {
        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/chainwatch/ui/login.fxml"));
        Parent root = loader.load();

        Scene scene = new Scene(root, 1100, 650);
        URL cssUrl = getClass().getResource("/com/chainwatch/ui/styles.css");
        if (cssUrl != null) {
            scene.getStylesheets().add(cssUrl.toExternalForm());
        }

        primaryStage.setTitle("ChainWatch");
        primaryStage.setMinWidth(1100);
        primaryStage.setMinHeight(600);
        primaryStage.setScene(scene);
        primaryStage.setMaximized(true);
        primaryStage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}