package com.xsssentinel;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import com.xsssentinel.core.ContextMenu;
import com.xsssentinel.core.SentinelScanner;
import com.xsssentinel.core.XssActiveScanCheck;
import com.xsssentinel.payloads.PayloadManager;
import com.xsssentinel.ui.PayloadManagerPanel;
import com.xsssentinel.ui.SentinelPanel;

import javax.swing.*;

public class XssSentinel implements BurpExtension {

    private static final String TAB_NAME = "XSS-Sentinel";
    private static final String EXTENSION_NAME =
            "XSS-Sentinel - Active XSS Vulnerability Scanner";
    private static final String VERSION = "1.2.0";

    private SentinelScanner scanner;
    private SentinelPanel panel;

    @Override
    public void initialize(MontoyaApi api) {

        api.extension().setName(EXTENSION_NAME);

        api.logging().logToOutput("==============================================");
        api.logging().logToOutput(" XSS-Sentinel v" + VERSION + " loaded");
        api.logging().logToOutput(" Active XSS vulnerability scanner for Burp Suite Professional");
        api.logging().logToOutput("==============================================");

        // Initialize shared PayloadManager
        PayloadManager payloadManager = new PayloadManager();

        // Initialize UI panels
        panel = new SentinelPanel();
        panel.setApi(api);

        // Initialize Payload Manager Panel
        PayloadManagerPanel payloadManagerPanel =
                new PayloadManagerPanel(payloadManager);

        // Initialize scanner with shared PayloadManager
        scanner = new SentinelScanner(api, panel, payloadManager);

        // Connect Quick Test button
        panel.setQuickTestCallback(() -> {
            String targetUrl = panel.getTargetUrl();
            api.logging().logToOutput(
                    "Quick Test triggered: " + targetUrl);
            scanner.quickTest(targetUrl);
        });

        // Connect Quick Scan and Auth Scan buttons
        panel.setCrawlCallback((targetUrl, creds) -> {
            api.logging().logToOutput("Scan triggered: " + targetUrl);
            api.logging().logToOutput("Auth: "
                    + (creds.hasCredentials() ? "YES" : "NO"));
            scanner.crawlAndScan(targetUrl, creds);
        });

        // Connect pause/resume (Semaphore-based, owned by the scanner)
        panel.setPauseCallback(scanner::pause);
        panel.setResumeCallback(scanner::resume);

        // Register detection with Burp Scanner so findings are scheduled,
        // de-duplicated and reported as native Burp issues
        api.scanner().registerActiveScanCheck(
                new XssActiveScanCheck(api, payloadManager),
                ScanCheckType.PER_INSERTION_POINT);

        // Create tabbed panel
        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.setFont(new java.awt.Font("SansSerif",
                java.awt.Font.PLAIN, 12));

        // Tab 1 - Scanner
        tabbedPane.addTab("Scanner", panel.getPanel());

        // Tab 2 - Payload Manager
        tabbedPane.addTab("Payload Manager",
                payloadManagerPanel.getPanel());

        // Register combined UI tab
        api.userInterface().registerSuiteTab(TAB_NAME, tabbedPane);

        // Register right-click context menu
        api.userInterface().registerContextMenuItemsProvider(
                new ContextMenu(api, scanner, panel));

        // Passive parameter collection from Proxy traffic only (ignores
        // Scanner/Repeater/extension traffic, including our own payloads)
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(
                    HttpRequestToBeSent requestToBeSent) {
                try {
                    if (requestToBeSent.toolSource()
                            .isFromTool(ToolType.PROXY)) {
                        scanner.processProxyRequest(requestToBeSent);
                    }
                } catch (Exception e) {
                    api.logging().logToError(
                            "Handler error: " + e.getMessage());
                }
                return RequestToBeSentAction.continueWith(requestToBeSent);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(
                    HttpResponseReceived responseReceived) {
                return ResponseReceivedAction.continueWith(responseReceived);
            }
        });

        // Stop any running scan thread before the API goes away
        api.extension().registerUnloadingHandler(() -> {
            scanner.shutdown();
            api.logging().logToOutput("XSS-Sentinel unloaded");
        });

        panel.setStatus(
                "Ready - Paste URL with params for Quick Test, "
                        + "or use Quick Scan to crawl entire site");
    }
}