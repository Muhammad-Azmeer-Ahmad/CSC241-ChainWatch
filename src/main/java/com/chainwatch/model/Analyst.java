package com.chainwatch.model;

public class Analyst extends User {
    public Analyst(String username, String passwordHash, String salt) {
        super(username, passwordHash, salt);
    }

    @Override public String getRole() { return "ANALYST"; }
    @Override public boolean canManageUsers() { return false; }
    @Override public boolean canEditRules() { return false; }
}