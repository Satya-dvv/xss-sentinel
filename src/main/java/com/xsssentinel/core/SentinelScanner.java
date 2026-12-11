package com.xsssentinel.core;

import com.xsssentinel.analyzer.XssAnalyzer;
import com.xsssentinel.crawler.AppCrawler;
import com.xsssentinel.fuzzer.XssFuzzer;
import com.xsssentinel.payloads.PayloadManager;
import com.xsssentinel.ui.SentinelPanel;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Runs the scans started from the XSS-Sentinel tab and context menu.
 *
 * Threading model:
 *  - All network work runs on a single background thread whose reference
 *    is kept in {@link #activeThread} so it can be interrupted on unload.
 *  - {@link #scanning} is an AtomicBoolean so the "already running" guard
 *    is race-free.
 *  - Pause/resume and cancellation share one Semaphore ({@link PauseGate});
 *    interrupting the scan thread also releases it from a paused state.
 *  - All HTTP goes through Burp's networking stack (api.http()), so
 *    upstream proxy, TLS settings and logging apply.
 */
public class SentinelScanner {

    private final MontoyaApi api;
    /** Parameters collected passively from proxy traffic. Never cleared by a crawl. */
    private final AppCrawler passiveStore;
    private final XssFuzzer fuzzer;
    private final SentinelPanel panel;

    private final AtomicBoolean scanning = new AtomicBoolean(false);
    private final PauseGate pauseGate = new PauseGate();
    private volatile Thread activeThread;
    private volatile boolean cancelled = false;

    private static final int MAX_PAGES = 10;
    private static final String USER_AGENT =
            "Mozilla/5.0 (XSS-Sentinel Scanner)";

    private static final String M = PayloadManager.MARKER;

    private static final List<String> QUICK_PAYLOADS = List.of(
            "<script>alert('" + M + "')</script>",
            "\"><script>alert('" + M + "')</script>",
            "<img src=x onerror=alert('" + M + "')>",
            "'><svg onload=alert('" + M + "')>",
            "<svg/onload=alert('" + M + "')>"
    );

    @FunctionalInterface
    private interface ScanTask {
        void run() throws Exception;
    }

    /**
     * Pause gate backed by a single-permit Semaphore. The scan thread calls
     * {@link #await()} between requests: while paused it blocks in
     * acquire() without polling, and an interrupt (cancel) wakes it up.
     */
    private static final class PauseGate {
        private final Semaphore permit = new Semaphore(1);
        private final AtomicBoolean paused = new AtomicBoolean(false);

        void pause() {
            if (paused.compareAndSet(false, true)) {
                permit.acquireUninterruptibly();
            }
        }

        void resume() {
            if (paused.compareAndSet(true, false)) {
                permit.release();
            }
        }

        boolean isPaused() {
            return paused.get();
        }

        void await() throws InterruptedException {
            permit.acquire();
            permit.release();
        }
    }

    public SentinelScanner(MontoyaApi api, SentinelPanel panel,
                           PayloadManager payloadManager) {
        this.api = api;
        this.panel = panel;
        this.passiveStore = new AppCrawler();
        this.fuzzer = new XssFuzzer(payloadManager);
    }

    // ── Lifecycle ────────────────────────────────────────────────────

    private void startTask(String name, ScanTask task) {
        if (cancelled) return;
        if (!scanning.compareAndSet(false, true)) {
            panel.setStatus("Scan already in progress...");
            return;
        }
        pauseGate.resume();

        Thread t = new Thread(() -> {
            try {
                task.run();
            } catch (InterruptedException ie) {
                panel.setStatus("Scan stopped");
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                api.logging().logToError(name + " error: " + e.getMessage());
                panel.setStatus(name + " error - " + e.getMessage());
            } finally {
                activeThread = null;
                scanning.set(false);
            }
        }, "XSS-Sentinel-" + name);
        t.setDaemon(true);
        activeThread = t;
        t.start();
    }

    /** Called between units of work: honours pause and cancellation. */
    private void checkpoint() throws InterruptedException {
        if (cancelled || Thread.currentThread().isInterrupted()) {
            throw new InterruptedException();
        }
        pauseGate.await();
        if (cancelled) {
            throw new InterruptedException();
        }
    }

    public void pause() {
        pauseGate.pause();
    }

    public void resume() {
        pauseGate.resume();
    }

    public boolean isPaused() {
        return pauseGate.isPaused();
    }

    /** Stops any running scan. Called from the extension unload handler. */
    public void shutdown() {
        cancelled = true;
        pauseGate.resume();
        Thread t = activeThread;
        if (t != null) {
            t.interrupt();
            try {
                t.join(3000);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
    }

    // ── Passive collection ───────────────────────────────────────────

    public void processProxyRequest(HttpRequest request) {
        try {
            if (request == null) return;
            String url = request.url();
            String method = request.method();

            // De-duplicate BEFORE converting the body to a String so large
            // repeated POST bodies are not processed again.
            if (passiveStore.isVisited(url, method)) return;

            String body = request.bodyToString();
            String contentType = headerOrEmpty(request, "Content-Type");
            passiveStore.processRequest(url, method, getQueryString(url),
                    body, contentType);
            panel.incrementScanned();
        } catch (Exception e) {
            api.logging().logToError("Crawler error: " + e.getMessage());
        }
    }

    public int getPassiveInputCount() {
        return passiveStore.getTotalDiscovered();
    }

    // ── Quick Test ───────────────────────────────────────────────────

    public void quickTest(String targetUrl) {
        startTask("QuickTest", () -> {
            panel.setStatus("Quick Test started on: " + shortenUrl(targetUrl));

            String queryString = getQueryString(targetUrl);
            if (queryString.isEmpty()) {
                panel.setStatus("No parameters found in URL — "
                        + "try Quick Scan to crawl the site");
                return;
            }

            List<String> parameters = new ArrayList<>();
            for (String pair : queryString.split("&")) {
                String[] parts = pair.split("=", 2);
                if (parts.length >= 1 && !parts[0].isEmpty()) {
                    parameters.add(parts[0]);
                }
            }

            panel.setStatus("Testing " + parameters.size()
                    + " parameters with quick payloads...");

            XssAnalyzer analyzer = new XssAnalyzer();
            int found = 0;
            for (String parameter : parameters) {
                for (String payload : QUICK_PAYLOADS) {
                    checkpoint();
                    HttpRequestResponse rr = sendRequest(
                            targetUrl, parameter, payload, "GET", "");
                    String body = bodyOf(rr);
                    if (body.isEmpty()) continue;

                    XssAnalyzer.AnalysisResult result =
                            analyzer.analyze(body, payload, parameter);
                    if (result.isVulnerable()) {
                        panel.addResult(new XssFuzzer.FuzzResult(
                                targetUrl, parameter, payload,
                                result.getEvidence(), result.getType(),
                                true, "GET", rr));
                        found++;
                        break;
                    }
                }
            }

            panel.setStatus(found == 0
                    ? "Quick Test complete - No XSS found. Try Quick Scan for deeper testing."
                    : "Quick Test complete - Found " + found + " vulnerabilities!");
        });
    }

    // ── Crawl and scan ───────────────────────────────────────────────

    public void crawlAndScan(String targetUrl,
                             SentinelPanel.LoginCredentials creds) {
        startTask("Scan", () -> {
            // Crawl results go into their own store so passively collected
            // proxy parameters are never wiped by starting a crawl.
            AppCrawler crawlStore = new AppCrawler();

            String sessionCookie = "";
            if (creds != null && creds.hasCredentials()) {
                panel.setStatus("Logging in to: " + creds.loginUrl);
                sessionCookie = performLogin(creds);
                if (sessionCookie.isEmpty()) {
                    panel.setStatus("Login failed - check credentials");
                    return;
                }
                panel.setStatus("Login successful - starting crawl...");
            }

            panel.setStatus("Starting crawl of: " + targetUrl);
            Set<String> visited = new HashSet<>();
            List<String> queue = new ArrayList<>();
            queue.add(targetUrl);
            String baseDomain = getBaseDomain(targetUrl);
            int pageCount = 0;

            String directQuery = getQueryString(targetUrl);
            if (!directQuery.isEmpty()) {
                crawlStore.processRequest(targetUrl, "GET", directQuery, "", "");
                panel.incrementScanned();
            }

            while (!queue.isEmpty() && pageCount < MAX_PAGES) {
                checkpoint();
                String currentUrl = queue.remove(0);
                if (!visited.add(currentUrl)) continue;
                pageCount++;

                panel.setStatus("Crawling " + pageCount + "/" + MAX_PAGES
                        + ": " + shortenUrl(currentUrl));

                String html = fetchPage(currentUrl, sessionCookie);
                if (html.isEmpty()) continue;

                String qs = getQueryString(currentUrl);
                if (!qs.isEmpty()) {
                    crawlStore.processRequest(currentUrl, "GET", qs, "", "");
                    panel.incrementScanned();
                }

                extractFormInputs(html, currentUrl, crawlStore);

                for (String link : extractLinks(html, currentUrl, baseDomain)) {
                    if (!visited.contains(link)) queue.add(link);
                }
            }

            // Test crawl-discovered inputs plus any proxy-captured inputs
            // for the same host (read-only; the passive store is untouched).
            List<AppCrawler.CrawledInput> inputs =
                    new ArrayList<>(crawlStore.getDiscoveredInputs());
            Set<String> seen = new HashSet<>();
            for (AppCrawler.CrawledInput in : inputs) seen.add(inputKey(in));
            for (AppCrawler.CrawledInput in : passiveStore.getDiscoveredInputs()) {
                if (baseDomain.equalsIgnoreCase(getBaseDomain(in.getUrl()))
                        && seen.add(inputKey(in))) {
                    inputs.add(in);
                }
            }

            if (inputs.isEmpty()) {
                panel.setStatus("No inputs found - "
                        + "try browsing manually through Burp proxy");
                return;
            }

            String cookie = sessionCookie;
            int count = 0;
            for (AppCrawler.CrawledInput input : inputs) {
                checkpoint();
                count++;
                panel.setStatus("Testing " + count + "/" + inputs.size()
                        + " - " + input.getParameter()
                        + " @ " + shortenUrl(input.getUrl()));

                List<XssFuzzer.FuzzResult> results = fuzzer.fuzz(input,
                        (url, parameter, payload, method) -> {
                            checkpoint();
                            return sendRequest(url, parameter, payload,
                                    method, cookie);
                        });
                if (!results.isEmpty()) panel.addResults(results);
            }

            panel.setStatus("Scan complete - " + inputs.size()
                    + " inputs tested");
        });
    }

    // ── Scan a request selected in another Burp tool ─────────────────

    /**
     * Fuzzes the URL and body parameters of existing requests, using each
     * request as the template so its headers and cookies are kept.
     */
    public void scanRequests(List<HttpRequest> baseRequests) {
        startTask("RequestScan", () -> {
            XssAnalyzer analyzer = new XssAnalyzer();
            int tested = 0;
            int found = 0;
            for (HttpRequest baseRequest : baseRequests) {
                List<ParsedHttpParameter> params = new ArrayList<>();
                for (ParsedHttpParameter p : baseRequest.parameters()) {
                    if (p.type() == HttpParameterType.URL
                            || p.type() == HttpParameterType.BODY) {
                        params.add(p);
                    }
                }
                for (ParsedHttpParameter p : params) {
                    tested++;
                    panel.setStatus("Testing " + p.name() + " @ "
                            + shortenUrl(baseRequest.url()));
                    for (String payload : fuzzer.getPayloads()) {
                        checkpoint();
                        HttpRequest req = baseRequest.withUpdatedParameters(
                                HttpParameter.parameter(p.name(),
                                        encodeValue(payload), p.type()));
                        HttpRequestResponse rr;
                        try {
                            rr = api.http().sendRequest(req);
                        } catch (Exception e) {
                            continue;
                        }
                        String body = bodyOf(rr);
                        if (body.isEmpty()) continue;
                        XssAnalyzer.AnalysisResult r =
                                analyzer.analyze(body, payload, p.name());
                        if (r.isVulnerable()) {
                            panel.addResult(new XssFuzzer.FuzzResult(
                                    baseRequest.url(), p.name(), payload,
                                    r.getEvidence(), r.getType(), true,
                                    baseRequest.method(), rr));
                            found++;
                            break;
                        }
                    }
                }
            }
            panel.setStatus(tested == 0
                    ? "No URL or body parameters in the selected request(s)"
                    : "Request scan complete - " + tested
                      + " parameters tested, " + found + " vulnerable");
        });
    }

    // ── HTTP via Burp's networking stack ─────────────────────────────

    private String performLogin(SentinelPanel.LoginCredentials creds) {
        try {
            String body = URLEncoder.encode(creds.usernameParam, StandardCharsets.UTF_8)
                    + "=" + URLEncoder.encode(creds.username, StandardCharsets.UTF_8)
                    + "&" + URLEncoder.encode(creds.passwordParam, StandardCharsets.UTF_8)
                    + "=" + URLEncoder.encode(creds.password, StandardCharsets.UTF_8);

            HttpRequest req = HttpRequest.httpRequestFromUrl(creds.loginUrl)
                    .withMethod("POST")
                    .withHeader("User-Agent", USER_AGENT)
                    .withHeader("Content-Type", "application/x-www-form-urlencoded")
                    .withBody(body);

            HttpRequestResponse rr = api.http().sendRequest(req);
            if (rr == null || rr.response() == null) return "";

            StringBuilder cookie = new StringBuilder();
            for (var c : rr.response().cookies()) {
                if (cookie.length() > 0) cookie.append("; ");
                cookie.append(c.name()).append("=").append(c.value());
            }
            return cookie.toString();
        } catch (Exception e) {
            api.logging().logToError("Login error: " + e.getMessage());
            return "";
        }
    }

    private String fetchPage(String urlStr, String cookie) {
        try {
            HttpRequest req = HttpRequest.httpRequestFromUrl(urlStr)
                    .withHeader("User-Agent", USER_AGENT)
                    .withHeader("Accept", "text/html,application/xhtml+xml");
            if (cookie != null && !cookie.isEmpty()) {
                req = req.withHeader("Cookie", cookie);
            }
            HttpRequestResponse rr = api.http().sendRequest(req);
            if (rr == null || rr.response() == null) return "";
            HttpResponse resp = rr.response();
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) return "";
            return resp.bodyToString();
        } catch (Exception e) {
            api.logging().logToError("Fetch error: " + e.getMessage());
            return "";
        }
    }

    private HttpRequestResponse sendRequest(String url, String parameter,
                                            String payload, String method,
                                            String cookie) {
        try {
            URL parsed = new URL(url);
            String path = parsed.getPath();
            if (path == null || path.isEmpty()) path = "/";
            String query = parsed.getQuery();
            String value = encodeValue(payload);
            String base = parsed.getProtocol() + "://" + parsed.getAuthority() + "/";

            HttpRequest req;
            if (method.equalsIgnoreCase("GET")) {
                String newQuery = replaceOrAddParam(query, parameter, value);
                req = HttpRequest.httpRequestFromUrl(base)
                        .withPath(path + "?" + newQuery);
            } else {
                req = HttpRequest.httpRequestFromUrl(base)
                        .withPath(query == null || query.isEmpty()
                                ? path : path + "?" + query)
                        .withMethod("POST")
                        .withHeader("Content-Type",
                                "application/x-www-form-urlencoded")
                        .withBody(parameter + "=" + value);
            }

            req = req.withHeader("User-Agent", USER_AGENT)
                    .withHeader("Accept", "text/html,application/xhtml+xml");
            if (cookie != null && !cookie.isEmpty()) {
                req = req.withHeader("Cookie", cookie);
            }

            return api.http().sendRequest(req);
        } catch (Exception e) {
            api.logging().logToError("Request error: " + e.getMessage());
            return null;
        }
    }

    private static String replaceOrAddParam(String query, String parameter,
                                            String value) {
        StringBuilder out = new StringBuilder();
        boolean found = false;
        if (query != null && !query.isEmpty()) {
            for (String pair : query.split("&")) {
                if (out.length() > 0) out.append("&");
                String name = pair.split("=", 2)[0];
                if (name.equals(parameter)) {
                    out.append(parameter).append("=").append(value);
                    found = true;
                } else {
                    out.append(pair);
                }
            }
        }
        if (!found) {
            if (out.length() > 0) out.append("&");
            out.append(parameter).append("=").append(value);
        }
        return out.toString();
    }

    /**
     * Encodes only the characters that would break the request line or
     * parameter parsing. Angle brackets and quotes stay raw so the payload
     * is delivered as written (and is readable in Repeater).
     */
    static String encodeValue(String payload) {
        StringBuilder sb = new StringBuilder(payload.length() + 16);
        for (char c : payload.toCharArray()) {
            switch (c) {
                case '%': sb.append("%25"); break;
                case ' ': sb.append("%20"); break;
                case '&': sb.append("%26"); break;
                case '#': sb.append("%23"); break;
                case '+': sb.append("%2B"); break;
                case ';': sb.append("%3B"); break;
                case '\r': sb.append("%0D"); break;
                case '\n': sb.append("%0A"); break;
                default: sb.append(c);
            }
        }
        return sb.toString();
    }

    // ── HTML parsing helpers ─────────────────────────────────────────

    private static final Pattern FORM = Pattern.compile(
            "<form[^>]*>([\\s\\S]*?)</form>", Pattern.CASE_INSENSITIVE);
    private static final Pattern INPUT = Pattern.compile(
            "<(?:input|textarea|select)[^>]*name=[\"']?([^\"'>\\s]+)[\"']?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ACTION = Pattern.compile(
            "<form[^>]*action=[\"']?([^\"'>\\s]*)[\"']?", Pattern.CASE_INSENSITIVE);
    private static final Pattern METHOD = Pattern.compile(
            "<form[^>]*method=[\"']?([^\"'>\\s]*)[\"']?", Pattern.CASE_INSENSITIVE);
    private static final Pattern HREF = Pattern.compile(
            "href=[\"']([^\"'#]+)[\"']", Pattern.CASE_INSENSITIVE);

    private void extractFormInputs(String html, String pageUrl,
                                   AppCrawler store) {
        Matcher formMatcher = FORM.matcher(html);
        while (formMatcher.find()) {
            String formHtml = formMatcher.group(1);
            String action = pageUrl;
            String method = "GET";

            Matcher am = ACTION.matcher(formMatcher.group(0));
            if (am.find() && !am.group(1).isEmpty()) {
                String resolved = resolveUrl(pageUrl, am.group(1));
                if (resolved != null) action = resolved;
            }
            Matcher mm = METHOD.matcher(formMatcher.group(0));
            if (mm.find() && !mm.group(1).isEmpty()) {
                method = mm.group(1).toUpperCase();
            }

            // Collect all field names first, then register the form once
            StringBuilder fields = new StringBuilder();
            Matcher im = INPUT.matcher(formHtml);
            while (im.find()) {
                if (fields.length() > 0) fields.append("&");
                fields.append(im.group(1)).append("=test");
            }
            if (fields.length() == 0) continue;

            boolean post = method.equals("POST");
            store.processRequest(action, method,
                    post ? "" : fields.toString(),
                    post ? fields.toString() : "",
                    post ? "application/x-www-form-urlencoded" : "");
            panel.incrementScanned();
        }
    }

    private List<String> extractLinks(String html, String baseUrl,
                                      String baseDomain) {
        List<String> links = new ArrayList<>();
        Matcher m = HREF.matcher(html);
        while (m.find()) {
            String href = m.group(1).trim();
            if (href.isEmpty() || href.startsWith("javascript:")
                    || href.startsWith("mailto:")) continue;
            String full = resolveUrl(baseUrl, href);
            if (full != null && baseDomain.equalsIgnoreCase(getBaseDomain(full))) {
                links.add(full);
            }
        }
        return links;
    }

    private String resolveUrl(String base, String relative) {
        try {
            return new URL(new URL(base), relative).toString();
        } catch (Exception e) {
            return null;
        }
    }

    private String getBaseDomain(String url) {
        try {
            return new URL(url).getHost();
        } catch (Exception e) {
            return url;
        }
    }

    private static String inputKey(AppCrawler.CrawledInput in) {
        return in.getMethod() + " " + in.getUrl() + " " + in.getParameter();
    }

    private static String bodyOf(HttpRequestResponse rr) {
        if (rr == null || rr.response() == null) return "";
        String b = rr.response().bodyToString();
        return b == null ? "" : b;
    }

    private static String headerOrEmpty(HttpRequest request, String name) {
        try {
            String v = request.headerValue(name);
            return v != null ? v : "";
        } catch (Exception e) {
            return "";
        }
    }

    private String getQueryString(String url) {
        int index = url.indexOf("?");
        return index == -1 ? "" : url.substring(index + 1);
    }

    private String shortenUrl(String url) {
        if (url == null) return "";
        return url.length() > 50 ? url.substring(0, 50) + "..." : url;
    }

    public void clearPassiveData() {
        passiveStore.clear();
        panel.setStatus("Captured proxy parameters cleared - Ready");
    }

    public boolean isScanning() {
        return scanning.get();
    }
}
