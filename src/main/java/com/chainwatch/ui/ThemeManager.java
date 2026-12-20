// src/main/java/com/chainwatch/ui/ThemeManager.java
package com.chainwatch.ui;

import javafx.scene.Scene;
import javafx.scene.control.DialogPane;

import java.net.URL;
import java.util.prefs.Preferences;

public final class ThemeManager {

    private static final String KEY_DARK_THEME = "darkTheme";
    private static final String STYLES_CSS = "/com/chainwatch/ui/styles.css";
    private static final String DARK_CSS = "/com/chainwatch/ui/dark.css";

    private static volatile boolean darkCache = loadFromPrefs();

    private ThemeManager() {
    }

    public static boolean isDark() {
        return darkCache;
    }

    public static void setDark(boolean dark) {
        darkCache = dark;
        try {
            Preferences prefs = Preferences.userNodeForPackage(ThemeManager.class);
            prefs.putBoolean(KEY_DARK_THEME, dark);
        } catch (Exception ignored) {
            // Fall back to in-memory state if Preferences is unavailable
        }
    }

    public static void apply(Scene scene) {
        if (scene == null) {
            return;
        }
        String stylesUrl = resolveStylesheet(STYLES_CSS);
        String darkUrl = resolveStylesheet(DARK_CSS);
        boolean dark = isDark();

        if (stylesUrl != null && !scene.getStylesheets().contains(stylesUrl)) {
            scene.getStylesheets().add(stylesUrl);
        }
        if (darkUrl != null) {
            if (dark) {
                if (!scene.getStylesheets().contains(darkUrl)) {
                    scene.getStylesheets().add(darkUrl);
                }
            } else {
                scene.getStylesheets().remove(darkUrl);
            }
        }
    }

    public static void applyToDialog(DialogPane pane) {
        if (pane == null) {
            return;
        }
        String stylesUrl = resolveStylesheet(STYLES_CSS);
        String darkUrl = resolveStylesheet(DARK_CSS);
        boolean dark = isDark();

        if (stylesUrl != null && !pane.getStylesheets().contains(stylesUrl)) {
            pane.getStylesheets().add(stylesUrl);
        }
        if (darkUrl != null) {
            if (dark) {
                if (!pane.getStylesheets().contains(darkUrl)) {
                    pane.getStylesheets().add(darkUrl);
                }
            } else {
                pane.getStylesheets().remove(darkUrl);
            }
        }
    }

    private static boolean loadFromPrefs() {
        try {
            Preferences prefs = Preferences.userNodeForPackage(ThemeManager.class);
            return prefs.getBoolean(KEY_DARK_THEME, false);
        } catch (Exception e) {
            return false;
        }
    }

    private static String resolveStylesheet(String path) {
        URL url = ThemeManager.class.getResource(path);
        return url != null ? url.toExternalForm() : null;
    }
}