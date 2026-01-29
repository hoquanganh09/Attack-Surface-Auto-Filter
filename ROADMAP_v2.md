# Roadmap v2.0 - Attack Surface Auto-Filter

To elevate the tool from an "Advanced Filter" to a comprehensive "AI-Powered Pentest Assistant", the following features are proposed for version 2.0.

## 1. AI Integration (OpenAI/Gemini Bridge)
**Goal**: Use LLMs to understand the context of requests and suggest deeper attack vectors.

-   **"Explain This Endpoint"**: Right-click a request → Send to AI. Structure:
    ```
    Prompt: Analyze this HTTP request. What is its business logic? What are top 3 security risks?
    Input: Method + path + params + samples.
    Output: Summary + Risks.
    ```
-   **Smart Fuzzing Generation**: AI generates context-aware payloads (e.g., if param is `dob=2023-01-01`, generate date-based logic bugs instead of generic XSS).
-   **Config**: API Key management in Config tab.

## 2. Fuzzing Bridge
**Goal**: Seamless transition from Checklist to Active Attack.

-   **Integration**: Right-click "Fuzz Param..." → Send to specific Intruder/Turbo Intruder tab with payload markers already placed.
-   **Payload Sets**: Bundled high-quality fuzzing lists (Seclists subset) for common vulns (XSS/SQLi/LFI) accessible directly within the extension.

## 3. Reporting Engine
**Goal**: Reduce documentation time for Pentesters.

-   **Formats**: HTML and DOCX export.
-   **Content**:
    -   Summary of Attack Surface (Total endpoints, coverage %).
    -   Detailed Vulnerability Table (only rows with Vulns checked).
    -   Evidence Snippets (Request/Response headers + relevant body parts).
-   **Customization**: Allow custom templates/logos.

## 4. Collaborative State (Real-time Sync)
**Goal**: Multiple pentesters working on the same project.

-   **Mechanism**: Sync `.asaf` state via a shared file server or simple WebSocket server.
-   **Conflict Resolution**: Merge strategies for concurrent edits (e.g., User A ticks XSS, User B ticks IDOR -> Both ticked).

## 5. UI/UX Enhancements
-   **Config UI Form**: Replace the raw JSON text area with a proper Form UI (Inputs for Regex, Checkboxes for booleans).
-   **Dark Mode Optimization**: Better color palette for "Highlight" rows in Burp's dark theme.
-   **Dashboard**: A visual graph (Pie chart) showing "Tested vs Untested" and "Vulnerability Distribution".
