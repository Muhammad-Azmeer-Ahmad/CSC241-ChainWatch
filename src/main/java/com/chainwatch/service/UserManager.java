package com.chainwatch.service;

import com.chainwatch.model.Admin;
import com.chainwatch.model.Analyst;
import com.chainwatch.model.User;
import java.util.ArrayList;
import java.util.List;

public class UserManager {
    // STUB: replace with SQLite and hashed passwords later
    public User login(String username, String password) {
        if ("admin".equals(username) && "admin123".equals(password)) return new Admin("admin", "", "");
        if ("analyst".equals(username) && "analyst123".equals(password)) return new Analyst("analyst", "", "");
        return null;
    }

    public List<User> getAllUsers() {
        List<User> users = new ArrayList<>();
        users.add(new Admin("admin", "", ""));
        users.add(new Analyst("analyst", "", ""));
        return users;
    }

    public void addUser(String username, String password, String role) { }
    public void removeUser(String username) { }
}