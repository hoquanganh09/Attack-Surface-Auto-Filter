# Attack Surface Auto-Filter - User Guide (English)

## 1. Overview
Attack Surface Auto-Filter is a Burp Suite extension that:
- Removes noisy requests and keeps only endpoints worth testing.
- Groups endpoints by function and shows them in a tree view.
- Provides an Excel-like checklist with customizable vulnerability columns.
- Adds passive hints (reflection, errors, data leaks, tech fingerprinting).
- Supports sitemap import, Swagger discovery, payload generator, and persistence.

## 2. Requirements
- Build: Java 8+ and Gradle.
- Run: Burp Suite (Professional or Community).

## 3. Build
```
gradle clean shadowJar
```
Output:
```
build/libs/attack-surface-auto-filter-1.0.0-all.jar
```

If your repo has a Gradle wrapper, you can use:
```
./gradlew clean shadowJar
```

## 4. Install in Burp
1. Burp Suite -> Extender -> Extensions -> Add
2. Extension type: Java
3. Select the jar: build/libs/attack-surface-auto-filter-1.0.0-all.jar
4. Tab Attack Surface will appear.

## 5. Core Workflow
1. Browse/crawl normally in Burp (Proxy/Repeater/Intruder).
2. Extension normalizes and filters out noise.
3. Endpoints are grouped by Function and shown in the table + tree.
4. Use checklist columns to track testing progress.
5. Export Excel or save/load project to continue later.

## 6. UI Layout
### 6.1 Toolbar (row 1)
- Import Sitemap: import from Burp Target sitemap.
- Export Excel: export checklist to .xlsx.
- Save Project / Load Project: persist table state (.asaf).
- Export Settings / Import Settings: save or restore config (JSON).
- Monitor Scanner: include Burp Scanner traffic (default OFF).
- Only in-scope: honor Burp Target scope.
- Allowlist: comma-separated host allowlist (auto-apply or Apply).
- Clear: clear current data.
- Pause/Resume: stop/resume processing.

### 6.2 Toolbar (row 2)
- Search: search by Function, URL, Reason, Hints, Note, Method, etc.
- Raw URL: include raw URL in search (more noise).
- Hide Done / Hide Tagged: quick toggles.
- Reset Filters: clear all filters.
- Filters: popup for advanced filters (error/leak/reflected/discovered, priority).
- Columns: show/hide columns + Compact View.
- Vuln Columns: add/edit/remove vuln columns.
- Status / Tech / Stats: status line, detected stack, counters.

### 6.3 Table Columns (default)
No, Function, Method, Status, Size, Type, Priority, Source, Reason, URL (Clean), URL (Raw), Hints, Note, <Vuln>, Done

Notes:
- Function is editable (label only). Tree view still uses original path.
- URL (Clean) removes noise params.
- URL (Raw) keeps the original URL.
- Column visibility and widths are saved automatically.

### 6.4 Request/Response Preview
Bottom panel shows the first sample request and response for the selected row.

### 6.5 Tree View
Left tree groups endpoints by function path.
Right-click:
- Expand all
- Collapse all
- Copy function path

## 7. Context Menu (Table)
- Copy function path
- Copy example URL
- Copy clean URL
- Mark Done / Clear Done (multi-select)
- Set Note (Selected)
- Set Function Label (Selected)
- Generate Payloads: IDOR / XSS / SQLi
- Mark as Noise (path or param)

## 8. Zero Noise Logic
Keep endpoints if any condition is true:
- Has non-noise params
- Write method (POST/PUT/PATCH/DELETE)
- Action keywords in path
- Auth/file path patterns
- ID-like segments in path
- Reflection, Error, or Leak found

Drop:
- Static assets (.js, .css, .png, ...)
- Paths matching noisePathContains
- Requests with no risk signals

## 9. Passive Intelligence
Enabled by default:
- Reflection detector
- Error keyword detection
- Sensitive data scan
- Tech fingerprinting

All are configurable in the Config tab.

## 10. Export Excel
- Choose columns before export (defaults to visible columns).
- Save presets (Load / Save / Rename / Delete).
- Export runs in the background; status shows progress.

## 11. Persistence
- Save Project: saves table state and config to .asaf.
- Load Project: restores full state.
- UI state (columns, filters, splitters) is saved automatically in Burp settings.

## 12. Config (JSON)
Common keys:
- hostAllowlist
- noiseParams
- noisePathContains
- vulnColumns
- actionKeywords
- heuristicRules
- sensitiveRegex
- errorKeywords
- reflectionScan
- techSignatures
- autoImportSwagger
- options.onlyInScope
- options.enableScannerTraffic
- options.enableResponseBodyScan
- uiState (UI layout + filters + export presets)

## 13. Tips
- Use Mark as Noise to quickly suppress recurring junk.
- Use Hide Done to focus on remaining work.
- Keep URL (Raw) hidden by default for cleaner views.