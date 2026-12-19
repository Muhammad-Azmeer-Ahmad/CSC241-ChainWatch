package com.chainwatch;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.stage.Stage;

public class ChainWatchApp extends Application {
    @Override
    public void start(Stage stage) {
        stage.setScene(new Scene(new Label("ChainWatch is running"), 400, 200));
        stage.setTitle("ChainWatch");
        stage.show();
    }
    public static void main(String[] args) { launch(args); }
}