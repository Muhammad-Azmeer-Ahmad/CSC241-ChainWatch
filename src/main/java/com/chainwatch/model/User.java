package com.chainwatch.model;

public abstract class User {
    private final String username;
    private final String passwordHash;
    private final String salt;

    protected User(String username, String passwordHash, String salt) {
        this.username = username;
        this.passwordHash = passwordHash;
        this.salt = salt;
    }

    public String getUsername() { return username; }
    public String getPasswordHash() { return passwordHash; }
    public String getSalt() { return salt; }

    public abstract String getRole();
    public abstract boolean canManageUsers();
    public abstract boolean canEditRules();
}