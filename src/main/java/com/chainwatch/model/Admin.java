package com.chainwatch.model;

public class Admin extends User {
    public Admin(String username, String passwordHash, String salt) {
        super(username, passwordHash, salt);
    }

    @Override public String getRole() { return "ADMIN"; }
    @Override public boolean canManageUsers() { return true; }
    @Override public boolean canEditRules() { return true; }
}