# Attack Surface Auto-Filter - Extension Specification (2026-01-28)

## 1. Mục tiêu
- **Zero Noise**: chỉ giữ request có khả năng test, loại bỏ rác.
- **Checklist Ready**: bảng kiểm tra dạng Excel, có cột tick theo dạng lỗi + cột Done.
- **Functional Grouping**: gom nhóm theo Function path, có tree view để lọc nhanh.
- **Passive Intelligence**: gợi ý, phát hiện lỗi/leak/reflection, fingerprint tech stack.
- **Support Tools**: import sitemap, swagger discovery, payload generator, export Excel, save/load project.

## 2. Nguồn dữ liệu (Input Sources)
- **Traffic thật**: Proxy / Repeater / Intruder.
- **Scanner traffic**: chỉ khi `options.enableScannerTraffic = true`.
- **Import Sitemap**: thủ công từ Burp Target Sitemap.
- **Swagger/OpenAPI**: tự phát hiện và import endpoints.
- **Scope/Allowlist**: chỉ nhận host in-scope (tuỳ chọn) + allowlist theo host.
- **Lưu ý**: chỉ xử lý **response** (cần response body để scan thụ động).

## 3. Normalization & Signature
- **Normalize path**:
  - URL decode (percent decode).
  - Bỏ slash cuối.
  - Thay segment số thuần → `{num}`, UUID → `{uuid}`, token-ish → `{token}`.
- **Signature**: `METHOD | normalizedPath | sortedParamKeys`.
- **Param parsing**:
  - Query string & x-www-form-urlencoded: parse key/value.
  - Multipart: lấy `name="..."`.
  - JSON: parse key/value; nếu body > 20KB coi là `json`.
- **Noise params**: bỏ qua param nằm trong `noiseParams` hoặc `utm_*`.
- **Noise paths**: bỏ qua nếu path chứa substring nằm trong `noisePathContains`.

## 4. Zero Noise (Giữ/Lọc)
### 4.1 Điều kiện giữ lại
Giữ endpoint nếu **ít nhất một** trong các tiêu chí sau:
- Có param không noise.
- Method ghi dữ liệu: POST/PUT/PATCH/DELETE.
- Path match `actionKeywords` (create/update/delete/login/...).
- Path match auth/file (`/login`, `/upload`, `/export`...).
- Path có `{num}` hoặc `{uuid}` hoặc `{token}`.
- Phát hiện **Reflected**, **Error**, hoặc **Leak**.

### 4.2 Điều kiện loại bỏ
- Static asset: `.js .css .png .jpg .gif .svg .woff .map ...`.
- Path match `noisePathContains`.
- Request không có param, không action, không write, không auth/file, không ID path, không error/leak/reflection.

## 5. Functional Grouping
- Tách `Function` bằng action keyword:
  - Nếu path có action segment, group theo prefix trước action.
  - Nếu không, group theo 2–3 segment đầu (đặc biệt với `api/v1/...`).
- **Tree view**: hiển thị theo Function path để lọc nhanh.
- **Sort order**: `Function -> Priority (HIGH → MED → LOW) -> Method`.

## 6. UI Checklist
### 6.1 Columns
`No, Function, Method, Status, Size, Type, Priority, Source, Reason, URL (Clean), URL (Raw), Hints, Note, <Vuln Columns>, Done`

- **Status/Size/Type**: lấy từ response gần nhất.
- **Source**: `Observed` hoặc `Discovered` (Swagger).
- **Reason**: PARAM/MUTATE/ACTION/AUTH/FILE/ID-PATH/REFLECTED/ERROR/LEAK.
- **Note**: ghi chú user + snippet từ Error/Leak (nếu có).
- **Function**: cho phép sửa tên hiển thị, tree vẫn theo function path gốc.
- **Vuln Columns**: có thể tuỳ biến (mặc định AuthN/AuthZ/IDOR/Inj/XSS/Upload).

### 6.2 Filters & Controls
- Search: lọc theo chuỗi (Function/URL/Reason/Hints/Note/Method/Priority/Source/Status/Type).
- Toggle: search thêm trên URL Raw (nhiều noise).
- Quick actions: Hide Done / Hide Tagged / Reset Filters.
- Filter popup: Only Untested, Hide Tagged, Has Error/Leak/Reflected/Discovered, Priority, Reset Filters.
- Columns settings: bật/tắt cột + Compact View (ẩn bớt metadata).
- Vuln Columns: cho phép thêm/sửa/xoá cột vuln.
- Bulk action: Mark Done / Clear Done / Set Note / Set Function Label (multi-select).
- UI state: lưu cột ẩn/hiện, compact view, filter, column widths, splitter positions.

### 6.3 Highlight
- Leak: nền đỏ nhạt.
- Error: nền cam nhạt.
- Reflected: nền vàng nhạt.
- Discovered: nền xám nhạt.

### 6.4 Preview
- Panel dưới hiển thị Request/Response mẫu đầu tiên của dòng đang chọn.

## 7. Passive Intelligence
### 7.1 Heuristic Hints
- Dựa trên tên param, gợi ý tag `?SQLi`, `?LFI`, `?SSRF`, `?RCE`, `?PrivEsc`, `?Redirect`...

### 7.2 Reflection Detector
- So khớp param value với response body.
- Điều kiện: value dài > 3, <= 200, tối đa 20 giá trị.
- Nếu match: thêm hint `Reflected`.

### 7.3 Error Pattern Shield
- Regex keyword lỗi (SQL syntax, stack trace, ...).
- Nếu match: thêm hint `Error` + lưu snippet `[ERROR] ...` vào Note.

### 7.4 Sensitive Data Scan
- Regex email/key/password…
- Nếu match: thêm leak note `[LEAK] ...`.

### 7.5 Tech Stack Fingerprint
- Dựa vào header (Server/X-Powered-By/Set-Cookie) + extension (`.php/.jsp/.aspx`).
- Hiển thị text `Tech: ...` trên toolbar.

## 8. Swagger/OpenAPI Discovery
- Phát hiện các đường dẫn swagger/openapi:
  - `swagger.json`, `openapi.json`, `swagger.yaml`, `openapi.yaml`, `/v2/api-docs`, `/v3/api-docs`.
- Parse JSON/YAML, trích endpoint và insert với Source=Discovered.
- Có chế độ xác nhận hoặc auto import (`autoImportSwagger`).

## 9. Persistence (Save/Load Project)
- **Save Project**: lưu toàn bộ bảng + trạng thái tick/note vào file `.asaf` (JSON).
- **Load Project**: nạp lại file `.asaf` và restore trạng thái.
- File `.asaf` bao gồm: groups, notes, checks, metadata, và config hiện tại.

## 10. Config JSON
Các trường chính (tab Config):
- `hostAllowlist: ["example.com", ...]`
- `noiseParams: ["_", "utm_source", ...]`
- `noisePathContains: ["/features/", "/widgets/", ...]`
- `vulnColumns: ["AuthN", "AuthZ", "IDOR", "Inj", "XSS", "Upload"]`
- `actionKeywords: "(?i).*/(create|update|...)"`
- `heuristicRules: [{ regex, hint }]`
- `sensitiveRegex: ["Label::regex", ...]` (hỗ trợ nhãn bằng `Label::`)
- `errorKeywords: ["SQL syntax", "ORA-", ...]`
- `reflectionScan: true|false`
- `techSignatures: [{ regex, name }]`
- `autoImportSwagger: true|false`
- `options.onlyInScope: true|false`
- `options.enableScannerTraffic: true|false`
- `options.enableResponseBodyScan: true|false`
- `uiState`: lưu trạng thái UI (cột ẩn/hiện, compact view, filters, export presets, column widths, splitter positions).

## 11. Performance & Limits
- Response body scan mặc định **10KB** để tránh lag.
- Swagger parse giới hạn **200KB**.
- Không dùng regex nặng cho reflection; dùng `contains`.
