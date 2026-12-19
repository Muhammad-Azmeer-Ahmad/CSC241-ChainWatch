package com.chainwatch.detection;

import com.chainwatch.model.Alert;
import com.chainwatch.model.AuthLogEvent;
import com.chainwatch.model.LogEvent;
import com.chainwatch.model.WebAccessLogEvent;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

public class CorrelationRule {
    private final SqlInjectionRule sqlRule = new SqlInjectionRule();
    private final XssRule xssRule = new XssRule();

    public Alert detectChain(String ip, List<LogEvent> eventsOfThatIp) {
        List<LogEvent> sorted = new ArrayList<>(eventsOfThatIp);
        sorted.sort(Comparator.comparing(LogEvent::getTimestamp));

        List<LogEvent> failures = new ArrayList<>();
        AuthLogEvent successEvent = null;
        List<LogEvent> injections = new ArrayList<>();

        for (LogEvent event : sorted) {
            if (successEvent == null) {
                if (event instanceof AuthLogEvent auth) {
                    if (!auth.isSuccess()) {
                        failures.add(auth);
                    } else if (failures.size() >= 3) {
                        successEvent = auth;
                    }
                }
            } else {
                if (event instanceof WebAccessLogEvent web) {
                    if (sqlRule.matches(web) || xssRule.matches(web)) {
                        injections.add(web);
                    }
                }
            }
        }

        if (successEvent == null || injections.isEmpty()) {
            return null;
        }

        List<LogEvent> evidence = new ArrayList<>();
        evidence.addAll(failures);
        evidence.add(successEvent);
        evidence.addAll(injections);

        return new Alert("AttackChainRule", ip, 3, 0, evidence);
    }
}