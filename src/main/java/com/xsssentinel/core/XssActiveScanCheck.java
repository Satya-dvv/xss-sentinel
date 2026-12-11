package com.xsssentinel.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import com.xsssentinel.analyzer.XssAnalyzer;
import com.xsssentinel.fuzzer.XssFuzzer;
import com.xsssentinel.payloads.PayloadManager;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static burp.api.montoya.scanner.AuditResult.auditResult;
import static burp.api.montoya.scanner.audit.issues.AuditIssue.auditIssue;

/**
 * XSS-Sentinel's detection engine registered as a Burp Scanner active
 * check. Burp handles scheduling, insertion points, encoding, issue
 * de-duplication and reporting; this class only decides whether a given
 * insertion point reflects an XSS payload unencoded.
 */
public class XssActiveScanCheck implements ActiveScanCheck {

    static final String ISSUE_NAME_REFLECTED =
            "Cross-site scripting (reflected) [XSS-Sentinel]";
    static final String ISSUE_NAME_DOM =
            "Cross-site scripting (JavaScript context) [XSS-Sentinel]";

    private static final Pattern PARAM_IN_DETAIL =
            Pattern.compile("insertion point <b>(.*?)</b>");

    private final MontoyaApi api;
    private final PayloadManager payloadManager;
    private final XssAnalyzer analyzer = new XssAnalyzer();

    public XssActiveScanCheck(MontoyaApi api, PayloadManager payloadManager) {
        this.api = api;
        this.payloadManager = payloadManager;
    }

    @Override
    public String checkName() {
        return "XSS-Sentinel reflected XSS";
    }

    @Override
    public AuditResult doCheck(HttpRequestResponse baseRequestResponse,
                               AuditInsertionPoint insertionPoint,
                               Http http) {

        // 1. Cheap reflection probe. If a random alphanumeric canary is not
        //    reflected at all, no payload will be either — skip this
        //    insertion point instead of sending every payload.
        String canary = PayloadManager.MARKER
                + ThreadLocalRandom.current().nextInt(100000, 999999);
        HttpRequestResponse probe = send(http, insertionPoint, canary);
        if (probe == null || probe.response() == null
                || !probe.response().bodyToString().contains(canary)) {
            return auditResult(new ArrayList<>());
        }

        // 2. Full payload set; stop at the first confirmed reflection.
        for (String payload : payloadManager.getAllPayloads()) {
            if (Thread.currentThread().isInterrupted()) {
                break;
            }
            HttpRequestResponse rr = send(http, insertionPoint, payload);
            if (rr == null || rr.response() == null) continue;

            String body = rr.response().bodyToString();
            XssAnalyzer.AnalysisResult result =
                    analyzer.analyze(body, payload, insertionPoint.name());
            if (!result.isVulnerable()) continue;

            return auditResult(List.of(buildIssue(
                    baseRequestResponse, insertionPoint, payload, rr,
                    result)));
        }

        return auditResult(new ArrayList<>());
    }

    private HttpRequestResponse send(Http http,
                                     AuditInsertionPoint insertionPoint,
                                     String payload) {
        try {
            HttpRequest req = insertionPoint.buildHttpRequestWithPayload(
                    ByteArray.byteArray(payload));
            return http.sendRequest(req);
        } catch (Exception e) {
            api.logging().logToError("Scan check request error: "
                    + e.getMessage());
            return null;
        }
    }

    private AuditIssue buildIssue(HttpRequestResponse base,
                                  AuditInsertionPoint insertionPoint,
                                  String payload,
                                  HttpRequestResponse rr,
                                  XssAnalyzer.AnalysisResult result) {

        // Highlight the payload in the request and its reflection in the
        // response so the issue is easy to verify in the Burp UI.
        List<Marker> reqMarkers = new ArrayList<>();
        for (Range r : insertionPoint.issueHighlights(
                ByteArray.byteArray(payload))) {
            reqMarkers.add(Marker.marker(r));
        }
        List<Marker> respMarkers = new ArrayList<>();
        String raw = rr.response().toString();
        int idx = raw.indexOf(payload);
        if (idx >= 0) {
            respMarkers.add(Marker.marker(idx, idx + payload.length()));
        }
        HttpRequestResponse evidence = rr
                .withRequestMarkers(reqMarkers)
                .withResponseMarkers(respMarkers);

        boolean dom = result.getType()
                == XssAnalyzer.VulnerabilityType.DOM_BASED;
        String name = dom ? ISSUE_NAME_DOM : ISSUE_NAME_REFLECTED;
        AuditIssueSeverity severity = dom
                ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.HIGH;

        String param = escapeHtml(insertionPoint.name());
        String detail = "The value of the insertion point <b>" + param
                + "</b> is copied into the response without encoding."
                + "<br><br>The payload <b>" + escapeHtml(payload)
                + "</b> was submitted and was echoed back unmodified, "
                + "which indicates that arbitrary script can be injected "
                + "into the page.<br><br>Confirm execution in a browser "
                + "before reporting.";

        // Reuse the existing remediation guidance from the results table
        XssFuzzer.FuzzResult fr = new XssFuzzer.FuzzResult(
                base.request().url(), insertionPoint.name(), payload,
                result.getEvidence(), result.getType(), true);
        String remediation = "<pre>" + escapeHtml(fr.getRemediation())
                + "</pre>";

        String background = "Cross-site scripting occurs when data from "
                + "a request is included in a response in an unsafe way. "
                + "An attacker can use it to run script in the victim's "
                + "browser in the context of the application.";
        String remediationBackground = "Encode all user-controlled data "
                + "for the context in which it is rendered, validate "
                + "input strictly, and deploy a Content Security Policy.";

        return auditIssue(
                name,
                detail,
                remediation,
                base.request().url(),
                severity,
                AuditIssueConfidence.FIRM,
                background,
                remediationBackground,
                severity,
                evidence);
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue existingIssue,
                                                 AuditIssue newIssue) {
        // Same issue type on the same URL and same insertion point is a
        // duplicate; keep the one already reported.
        if (existingIssue.name().equals(newIssue.name())
                && existingIssue.baseUrl().equals(newIssue.baseUrl())
                && paramOf(existingIssue).equals(paramOf(newIssue))) {
            return ConsolidationAction.KEEP_EXISTING;
        }
        return ConsolidationAction.KEEP_BOTH;
    }

    private static String paramOf(AuditIssue issue) {
        if (issue.detail() == null) return "";
        Matcher m = PARAM_IN_DETAIL.matcher(issue.detail());
        return m.find() ? m.group(1) : "";
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;")
                .replace("'", "&#x27;");
    }
}
