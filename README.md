# XSS-Sentinel – Active XSS Vulnerability Scanner

An active cross-site scripting scanner for **Burp Suite Professional**, built on the Montoya API.

## Features

- **Burp Scanner integration** – XSS-Sentinel registers an active scan check, so any active scan you run in Burp also tests every insertion point with its payload set. Findings appear as native Burp issues with request and response highlights, de-duplication and reporting.
- **Quick Test** – paste a URL with parameters and test them straight away.
- **Quick Scan / Auth Scan** – crawl a target (optionally after logging in) and test the discovered query and form parameters.
- **Right-click actions** in Proxy, Target, Repeater and Logger:
  - *Scan this request's parameters*: fuzzes the URL and body parameters and keeps the original headers and cookies.
  - *Crawl and scan from this URL*: uses the credentials configured in the Scanner tab.
- **Payload Manager** – 20 built-in payloads (basic, filter bypass, DOM, polyglot) plus your own, with .txt import and export.
- **Results dashboard** – severity, location and XSS type for each finding, plus Send to Repeater (the exact confirming request), Copy URL and remediation guidance.

All traffic goes through Burp's networking stack, so upstream proxy, TLS and logging settings apply.

## Installation

1. Download `xss-sentinel-1.2.0.jar` from the Releases page.
2. In Burp Suite: **Extensions → Installed → Add**, set the type to **Java**, then select the JAR.

To build from source: `./gradlew shadowJar` (requires JDK 17+).

## Changelog

### 1.2.0
- Detection is registered as a Burp Scanner active check (`registerActiveScanCheck`), with findings reported as `AuditIssue`s.
- Findings now require the exact payload to be reflected unencoded, which removes false positives from encoded reflections.
- All crawl and login requests use `api.http()` instead of `HttpURLConnection`.
- Scans run on one tracked background thread and stop cleanly when the extension unloads. Pause and resume use a Semaphore.
- The shared parameter stores are thread-safe, and the scan-running flag is an `AtomicBoolean`.
- Context-menu actions never block the UI thread, and their dialogs open on Burp's window.
- Starting a crawl no longer deletes parameters captured from Proxy traffic.
- The context-menu crawl uses the configured credentials.
- Payload import and export run in a `SwingWorker`.
- Table cell renderers reuse their components.
- Passive collection only reads Proxy traffic.

## 📸 Screenshot

![XSS-Sentinel in action](Screenshots/Demo_screenshot.png)

------

## ⚖️ Legal Disclaimer

XSS-Sentinel is designed for **authorized security testing only**. Only use this tool against applications you have **explicit permission** to test. The authors are not responsible for any misuse or damage caused by this tool.

---

## 🤝 Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Submit a pull request

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👨‍💻 Author

**Satya-dvv** — Security Researcher & Developer

---

## 🙏 Acknowledgements

- [PortSwigger](https://portswigger.net) for the Montoya API
- [OWASP](https://owasp.org) for XSS payload research
- The Burp Suite community