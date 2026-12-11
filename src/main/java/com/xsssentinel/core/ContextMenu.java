package com.xsssentinel.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import com.xsssentinel.ui.SentinelPanel;

import javax.swing.*;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/**
 * Right-click menu. Action listeners run on the Event Dispatch Thread, so
 * they only hand work to SentinelScanner (which runs it on its background
 * thread) and never make network calls themselves.
 */
public class ContextMenu implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final SentinelScanner scanner;
    private final SentinelPanel panel;

    public ContextMenu(MontoyaApi api, SentinelScanner scanner,
                       SentinelPanel panel) {
        this.api = api;
        this.scanner = scanner;
        this.panel = panel;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<Component> menuItems = new ArrayList<>();

        if (!event.isFromTool(ToolType.PROXY, ToolType.TARGET,
                ToolType.REPEATER, ToolType.LOGGER)) {
            return menuItems;
        }

        List<HttpRequest> requests = new ArrayList<>();
        for (HttpRequestResponse rr : event.selectedRequestResponses()) {
            if (rr.request() != null) requests.add(rr.request());
        }
        if (requests.isEmpty()) {
            event.messageEditorRequestResponse().ifPresent(
                    e -> requests.add(e.requestResponse().request()));
        }
        if (requests.isEmpty()) {
            return menuItems;
        }

        JMenuItem scanItem = new JMenuItem(
                "XSS-Sentinel — Scan this request's parameters");
        scanItem.addActionListener(e -> startRequestScan(requests));

        JMenuItem crawlItem = new JMenuItem(
                "XSS-Sentinel — Crawl and scan from this URL");
        crawlItem.addActionListener(e -> startCrawl(requests.get(0)));

        menuItems.add(scanItem);
        menuItems.add(crawlItem);
        return menuItems;
    }

    private void startRequestScan(List<HttpRequest> requests) {
        if (scanner.isScanning()) {
            showInfo("<html><b>A scan is already running.</b><br>"
                    + "Wait for it to finish, or pause it in the "
                    + "XSS-Sentinel tab.</html>");
            return;
        }
        scanner.scanRequests(new ArrayList<>(requests));
        showInfo("<html><b>XSS-Sentinel scan started</b><br><br>"
                + "Testing the URL and body parameters of "
                + requests.size() + " request(s).<br>"
                + "Headers and cookies from the original request are kept."
                + "<br><br>Results appear in the <b>XSS-Sentinel</b> tab."
                + "</html>");
    }

    private void startCrawl(HttpRequest request) {
        if (scanner.isScanning()) {
            showInfo("<html><b>A scan is already running.</b><br>"
                    + "Wait for it to finish, or pause it in the "
                    + "XSS-Sentinel tab.</html>");
            return;
        }

        // Use whatever credentials are configured in the Scanner tab
        SentinelPanel.LoginCredentials creds =
                panel.getConfiguredCredentials();
        String url = request.url();
        String authLine = creds.hasCredentials()
                ? "Authenticated as <b>" + escape(creds.username)
                  + "</b> (credentials from the Scanner tab)"
                : "<b>Unauthenticated</b> — fill in the Auth Scan fields "
                  + "in the XSS-Sentinel tab to crawl as a logged-in user";

        int choice = JOptionPane.showConfirmDialog(parent(),
                "<html><b>Crawl and scan from this URL?</b><br><br>"
                        + escape(shortenUrl(url)) + "<br><br>"
                        + authLine + "</html>",
                "XSS-Sentinel",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.QUESTION_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) return;

        scanner.crawlAndScan(url, creds);
    }

    private void showInfo(String html) {
        JOptionPane.showMessageDialog(parent(), html, "XSS-Sentinel",
                JOptionPane.INFORMATION_MESSAGE);
    }

    /** Anchor dialogs to Burp's main window (correct monitor). */
    private Component parent() {
        try {
            return api.userInterface().swingUtils().suiteFrame();
        } catch (Exception e) {
            return null;
        }
    }

    private static String escape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;");
    }

    private String shortenUrl(String url) {
        if (url == null) return "";
        return url.length() > 60 ? url.substring(0, 60) + "..." : url;
    }
}
