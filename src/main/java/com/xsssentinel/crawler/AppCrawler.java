package com.xsssentinel.crawler;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Thread-safe store of discovered inputs.
 *
 * Written by Burp's HTTP handler thread and read by background scan
 * threads and the context menu concurrently, so both collections are
 * concurrent and the de-duplication check is a single atomic add().
 */
public class AppCrawler {

    private final Set<String> visitedUrls = ConcurrentHashMap.newKeySet();
    private final List<CrawledInput> discoveredInputs = new CopyOnWriteArrayList<>();

    public static class CrawledInput {
        private final String url;
        private final String parameter;
        private final String method;
        private final InputType inputType;

        public enum InputType {
            QUERY_PARAM,
            FORM_FIELD,
            HEADER,
            COOKIE,
            JSON_FIELD
        }

        public CrawledInput(String url, String parameter, String method, InputType inputType) {
            this.url = url;
            this.parameter = parameter;
            this.method = method;
            this.inputType = inputType;
        }

        public String getUrl() { return url; }
        public String getParameter() { return parameter; }
        public String getMethod() { return method; }
        public InputType getInputType() { return inputType; }

        public String toString() {
            return "[" + method + "] " + url + " | Param: " + parameter + " | Type: " + inputType;
        }
    }

    private static String key(String url, String method) {
        return method + " " + url;
    }

    /**
     * Cheap pre-check so callers can skip expensive work (such as
     * converting a large request body to a String) for URL+method
     * combinations that were already processed.
     */
    public boolean isVisited(String url, String method) {
        return url == null || visitedUrls.contains(key(url, method));
    }

    public void processRequest(String url, String method, String queryString, String requestBody, String contentType) {

        // add() is atomic: only the first caller for a URL+method proceeds
        if (url == null || !visitedUrls.add(key(url, method))) {
            return;
        }

        List<CrawledInput> found = new ArrayList<>();

        // Extract query parameters from URL
        if (queryString != null && !queryString.isEmpty()) {
            extractQueryParams(url, method, queryString, found);
        }

        // Extract form fields from POST body
        if (requestBody != null && !requestBody.isEmpty()) {
            if (isFormEncoded(contentType)) {
                extractFormParams(url, method, requestBody, found);
            } else if (isJson(contentType)) {
                extractJsonParams(url, method, requestBody, found);
            }
        }

        if (!found.isEmpty()) {
            discoveredInputs.addAll(found);
        }
    }

    private void extractQueryParams(String url, String method, String queryString, List<CrawledInput> out) {
        for (String pair : queryString.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length >= 1 && !parts[0].isEmpty()) {
                out.add(new CrawledInput(url, parts[0], method,
                        CrawledInput.InputType.QUERY_PARAM));
            }
        }
    }

    private void extractFormParams(String url, String method, String body, List<CrawledInput> out) {
        for (String pair : body.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length >= 1 && !parts[0].isEmpty()) {
                out.add(new CrawledInput(url, parts[0], method,
                        CrawledInput.InputType.FORM_FIELD));
            }
        }
    }

    private void extractJsonParams(String url, String method, String body, List<CrawledInput> out) {
        String[] tokens = body.split("\"");
        for (int i = 1; i < tokens.length - 1; i += 2) {
            String key = tokens[i].trim();
            if (!key.isEmpty() && !key.startsWith("{") && !key.startsWith("[")) {
                out.add(new CrawledInput(url, key, method,
                        CrawledInput.InputType.JSON_FIELD));
            }
        }
    }

    private boolean isFormEncoded(String contentType) {
        return contentType != null &&
                contentType.toLowerCase().contains("application/x-www-form-urlencoded");
    }

    private boolean isJson(String contentType) {
        return contentType != null &&
                contentType.toLowerCase().contains("application/json");
    }

    public List<CrawledInput> getDiscoveredInputs() {
        return new ArrayList<>(discoveredInputs);
    }

    public Set<String> getVisitedUrls() {
        return new HashSet<>(visitedUrls);
    }

    public void clear() {
        visitedUrls.clear();
        discoveredInputs.clear();
    }

    public boolean isEmpty() {
        return discoveredInputs.isEmpty();
    }

    public int getTotalDiscovered() {
        return discoveredInputs.size();
    }
}
