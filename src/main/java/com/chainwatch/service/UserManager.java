package com.chainwatch.service;

import com.chainwatch.model.Admin;
import com.chainwatch.model.Analyst;
import com.chainwatch.model.User;
import com.chainwatch.util.PasswordHasher;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class UserManager {
    private final DatabaseManager db;

    public UserManager() {
        this.db = new DatabaseManager();
        seedDefaultUsers();
    }

    public UserManager(DatabaseManager db) {
        this.db = db;
        seedDefaultUsers();
    }

    private void seedDefaultUsers() {
        if (getAllUsers().isEmpty()) {
            addUser("admin", "admin123", "ADMIN");
            addUser("analyst", "analyst123", "ANALYST");
        }
    }

    public User login(String username, String password) {
        if (username == null || password == null || username.isBlank()) {
            return null;
        }

        String sql = "SELECT username, password_hash, salt, role FROM users WHERE username = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, username.trim());
            try (ResultSet rs = stmt.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                String user = rs.getString("username");
                String hash = rs.getString("password_hash");
                String salt = rs.getString("salt");
                String role = rs.getString("role");

                if (!PasswordHasher.verify(password, salt, hash)) {
                    return null;
                }

                if ("ADMIN".equalsIgnoreCase(role)) {
                    return new Admin(user, hash, salt);
                } else {
                    return new Analyst(user, hash, salt);
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Login query failed", e);
        }
    }

    public List<User> getAllUsers() {
        List<User> users = new ArrayList<>();
        String sql = "SELECT username, password_hash, salt, role FROM users ORDER BY username ASC";

        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                String user = rs.getString("username");
                String hash = rs.getString("password_hash");
                String salt = rs.getString("salt");
                String role = rs.getString("role");

                if ("ADMIN".equalsIgnoreCase(role)) {
                    users.add(new Admin(user, hash, salt));
                } else {
                    users.add(new Analyst(user, hash, salt));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to fetch users", e);
        }

        return users;
    }

    public void addUser(String username, String password, String role) {
        if (username == null || username.isBlank()
                || password == null || password.isBlank()
                || role == null || role.isBlank()) {
            throw new IllegalArgumentException("Username, password, and role must not be empty.");
        }

        String normalizedRole = role.trim().toUpperCase();
        if (!"ADMIN".equals(normalizedRole) && !"ANALYST".equals(normalizedRole)) {
            throw new IllegalArgumentException("Role must be ADMIN or ANALYST.");
        }

        String cleanUser = username.trim();
        if (userExists(cleanUser)) {
            throw new IllegalArgumentException("User already exists: " + cleanUser);
        }

        String salt = PasswordHasher.generateSalt();
        String hash = PasswordHasher.hash(password, salt);

        String sql = "INSERT INTO users (username, password_hash, salt, role) VALUES (?, ?, ?, ?)";
        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, cleanUser);
            stmt.setString(2, hash);
            stmt.setString(3, salt);
            stmt.setString(4, normalizedRole);
            stmt.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to add user: " + cleanUser, e);
        }
    }

    public void removeUser(String username) {
        if (username == null || username.isBlank()) {
            return;
        }

        String cleanUser = username.trim();
        String role = getUserRole(cleanUser);
        if (role == null) {
            return;
        }

        if ("ADMIN".equalsIgnoreCase(role) && countAdmins() <= 1) {
            throw new IllegalStateException("Cannot remove the last ADMIN user.");
        }

        String sql = "DELETE FROM users WHERE username = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, cleanUser);
            stmt.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to remove user: " + cleanUser, e);
        }
    }

    private boolean userExists(String username) {
        return getUserRole(username) != null;
    }

    private String getUserRole(String username) {
        String sql = "SELECT role FROM users WHERE username = ?";
        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, username);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("role");
                }
                return null;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to check user role", e);
        }
    }

    private int countAdmins() {
        String sql = "SELECT COUNT(*) FROM users WHERE UPPER(role) = 'ADMIN'";
        try (Connection conn = db.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            if (rs.next()) {
                return rs.getInt(1);
            }
            return 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to count admin users", e);
        }
    }
}