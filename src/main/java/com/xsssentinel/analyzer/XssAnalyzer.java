package com.xsssentinel.analyzer;

import com.xsssentinel.payloads.PayloadManager;
import java.util.ArrayList;
import java.util.List;

public class XssAnalyzer {

    public enum VulnerabilityType {
        REFLECTED,
        DOM_BASED,
        STORED,
        UNKNOWN
    }

    public static class AnalysisResult {
        private final boolean vulnerable;
        private final String payload;
        private final String evidence;
        private final String parameter;
        private final VulnerabilityType type;

        public AnalysisResult(boolean vulnerable, String payload,
                              String evidence, String parameter,
                              VulnerabilityType type) {
            this.vulnerable = vulnerable;
            this.payload = payload;
            this.evidence = evidence;
            this.parameter = parameter;
            this.type = type;
        }

        public boolean isVulnerable() { return vulnerable; }
        public String getPayload() { return payload; }
        public String getEvidence() { return evidence; }
        public String getParameter() { return parameter; }
        public VulnerabilityType getType() { return type; }

        public String toString() {
            return "[" + type + "] Parameter: " + parameter
                    + " | Payload: " + payload
                    + " | Evidence: " + evidence;
        }
    }

    public AnalysisResult analyze(String responseBody,
                                  String payload,
                                  String parameter) {

        if (responseBody == null || responseBody.isEmpty()) {
            return new AnalysisResult(false, payload,
                    "Empty response", parameter,
                    VulnerabilityType.UNKNOWN);
        }

        // The payload must come back byte-for-byte. If the application
        // HTML-encodes or strips any of the dangerous characters the
        // exact string will not be present, so this rejects encoded
        // reflections (the main source of false positives in <= 1.1.1).
        int idx = indexOfPayload(responseBody, payload);
        if (idx >= 0) {
            String evidence = extractEvidence(responseBody, idx,
                    payload.length());
            return new AnalysisResult(true, payload, evidence,
                    parameter, determineType(payload));
        }

        // Not vulnerable
        return new AnalysisResult(false, payload,
                "No XSS reflection detected", parameter,
                VulnerabilityType.UNKNOWN);
    }

    /**
     * Returns the offset of the payload in the response, or -1.
     * Used by the active scan check to place response markers.
     */
    public static int indexOfPayload(String responseBody, String payload) {
        if (responseBody == null || payload == null || payload.isEmpty()) {
            return -1;
        }
        return responseBody.indexOf(payload);
    }

    private VulnerabilityType determineType(String payload) {
        String p = payload.toLowerCase();
        if (p.startsWith("#")
                || p.contains("document.")
                || p.contains("innerhtml")
                || p.contains("window.")) {
            return VulnerabilityType.DOM_BASED;
        }
        if (p.contains("<script")
                || p.contains("<img")
                || p.contains("<svg")
                || p.contains("<iframe")
                || p.contains("onerror")
                || p.contains("onload")
                || p.contains("onfocus")
                || p.contains("ontoggle")) {
            return VulnerabilityType.REFLECTED;
        }
        return VulnerabilityType.REFLECTED;
    }

    private String extractEvidence(String responseBody, int index,
                                   int length) {
        int start = Math.max(0, index - 40);
        int end = Math.min(responseBody.length(), index + length + 40);
        return "..." + responseBody.substring(start, end) + "...";
    }

    public List<String> getSuggestedPayloads(String responseBody) {
        List<String> suggested = new ArrayList<>();
        if (responseBody.contains("<input")) {
            suggested.add("<img src=x onerror=alert('"
                    + PayloadManager.MARKER + "')>");
        }
        if (responseBody.contains("value=")) {
            suggested.add("'\"><script>alert('"
                    + PayloadManager.MARKER + "')</script>");
        }
        if (responseBody.contains("href=")) {
            suggested.add("#<img src=x onerror=alert('"
                    + PayloadManager.MARKER + "')>");
        }
        return suggested;
    }
}