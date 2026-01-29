# Attack Surface Auto-Filter (Burp Extension)

![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Extension-orange) ![Java](https://img.shields.io/badge/Java-11%2B-blue) ![License](https://img.shields.io/badge/License-MIT-green)

A powerful **Burp Suite Extension** designed to streamline the pentesting workflow by automatically filtering noise, grouping endpoints by function, and providing an Excel-like checklist with intelligent passive scanning.

Turn your Burp Proxy history into a clean, actionable **Attack Surface Checklist**.

## 🚀 Key Features

### 1. Zero Noise Filter
Automatically drops irrelevant requests to keep your workspace clean.
- **Keeps**: Requests with parameters, interesting methods (POST/PUT/DELETE), action keywords (login, upload, create), or sensitive paths.
- **Drops**: Static assets (.js, .css, .png), noise parameters (`_`, `utm_*`), and purely informational GET requests with no params.

### 2. Intelligent Passive Scan
Acts as a passive assistant to detect potential vulnerabilities on the fly:
- **Reflection Detector**: Identifies input parameters reflected in the response body (potential XSS/SSTI).
- **Error Shield**: Detects technical error messages (SQL syntax, stack traces) in responses.
- **Sensitive Data Leak**: Highlights responses containing emails, API keys, or private tokens.
- **Heuristic Hints**: Tags parameters based on naming conventions (e.g., `redirect_url` → `?Redirect`, `file_path` → `?LFI`).
- **Tech Fingerprint**: Identifies technology stack (Java, PHP, Nginx...) from headers and extensions.

### 3. Smart Checklist UI
- **Excel-like Table**: Manage endpoints with columns for Vulnerability Checks (AuthN, AuthZ, SQLi, XSS...), Notes, and Status.
- **Tree View**: Visualize the application structure (`/api/v1/users`) for better coverage analysis.
- **Functional Grouping**: Automatically groups related requests (e.g., `/api/users/create` and `/api/users/1/update` group under `/api/users`).
- **Done & Hide**: Mark endpoints as "Done" and hide them to focus on untested areas.

### 4. Productivity Tools
- **Payload Generator**: Right-click context menu to generate ready-to-use payloads (IDOR, XSS, SQLi) tailored to the request's parameters.
- **Swagger/OpenAPI Discovery**: Automatically detects and offers to import API endpoints from `swagger.json` or `api-docs`.
- **Sitemap Import**: Import directly from Burp's Target Sitemap.
- **Persistence**: Save/Load your entire project state (Checklist, Notes, Config) to `.asaf` files.

## 📥 Installation

1.  **Build** the project:
    ```bash
    ./gradlew clean shadowJar
    ```
2.  **Load** into Burp Suite:
    -   Go to **Extender** > **Extensions**.
    -   Click **Add**.
    -   Select **Java** and choose `build/libs/attack-surface-auto-filter-1.0.0-all.jar`.
3.  The **Attack Surface** tab will appear.

## 📖 Usage Workflow

1.  **Proxy/Intruder**: Just use Burp normally. Relevant requests are automatically captured and filtered into the **Attack Surface** tab.
2.  **Review**: Use the Tree View or Search to find interesting functions.
3.  **Analyze**: Check "Hints" column for passive insights (Reflected, Error, etc.).
4.  **Test**: Right-click to generate payloads or send to Repeater.
5.  **Track**: Tick vulnerability boxes if bugs are found. Mark "Done" when finished.
6.  **Save**: Use "Save Project" to backup your work or "Export Excel" for reporting.

## 🛠 Configuration

The extension comes with a `Config` tab allowing full customization (JSON format):
-   `noiseParams`: Add parameter names to ignore.
-   `actionKeywords`: Regex for paths to always keep (e.g., `admin`, `login`).
-   `sensitiveRegex`: Define custom regex for data leak detection.
-   `vulnColumns`: Customize the columns in your checklist (e.g., add "BOLA", "RCE").

## 🤝 Contributing

Contributions are welcome! Please submit a Pull Request or open an Issue for bug reports and feature requests.

## 📜 License

This project is licensed under the MIT License.
