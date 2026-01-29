package burp;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class GroupEntry {
    private final String signature;
    private final String method;
    private final String functionPath;
    private String functionLabel;
    private final List<String> paramKeysSorted;
    private final List<String> hints;
    private final List<String> reasons;
    private final Map<String, Boolean> vulnChecks;
    private String priority;
    private int count;
    private long firstSeen;
    private long lastSeen;
    private final Deque<String> exampleUrls;
    private String note;
    private boolean done;
    private boolean leak;
    private String leakNote;
    private String errorNote;
    private boolean reflected;
    private boolean discovered;
    private int lastStatusCode;
    private int lastResponseSize;
    private String lastResponseContentType;
    private String sampleRequest;
    private String sampleResponse;
    private transient String cachedNoiseKey = "";
    private transient String cachedCleanUrl = "";
    private transient String cachedSearchClean = "";
    private transient String cachedSearchRaw = "";

    public GroupEntry(NormalizedRequest request, HttpEvent event, List<String> vulnColumns) {
        this.signature = request.getSignature();
        this.method = request.getMethod();
        this.functionPath = request.getFunctionPath();
        this.functionLabel = request.getFunctionPath();
        this.paramKeysSorted = new ArrayList<>(request.getParamKeysSorted());
        this.hints = new ArrayList<>(request.getHints());
        this.reasons = new ArrayList<>(request.getReasons());
        this.vulnChecks = new LinkedHashMap<>();
        syncVulnColumns(vulnColumns);
        this.priority = request.getPriority();
        this.count = 0;
        this.firstSeen = 0L;
        this.lastSeen = 0L;
        this.exampleUrls = new ArrayDeque<>();
        this.note = "";
        this.leak = false;
        this.leakNote = "";
        this.errorNote = "";
        this.reflected = false;
        this.discovered = false;
        this.lastStatusCode = 0;
        this.lastResponseSize = 0;
        this.lastResponseContentType = "";
        this.sampleRequest = "";
        this.sampleResponse = "";
        update(request, event);
    }

    private GroupEntry(String signature,
                       String method,
                       String functionPath,
                       String functionLabel,
                       List<String> paramKeysSorted,
                       List<String> hints,
                       List<String> reasons,
                       Map<String, Boolean> vulnChecks,
                       String priority,
                       int count,
                       long firstSeen,
                       long lastSeen,
                       Deque<String> exampleUrls,
                       String note,
                       boolean done,
                       boolean leak,
                       String leakNote,
                       String errorNote,
                       boolean reflected,
                       boolean discovered,
                       int lastStatusCode,
                       int lastResponseSize,
                       String lastResponseContentType,
                       String sampleRequest,
                       String sampleResponse) {
        this.signature = signature;
        this.method = method;
        this.functionPath = functionPath;
        this.functionLabel = functionLabel == null ? functionPath : functionLabel;
        this.paramKeysSorted = new ArrayList<>(paramKeysSorted);
        this.hints = new ArrayList<>(hints);
        this.reasons = new ArrayList<>(reasons);
        this.vulnChecks = new LinkedHashMap<>(vulnChecks);
        this.priority = priority;
        this.count = count;
        this.firstSeen = firstSeen;
        this.lastSeen = lastSeen;
        this.exampleUrls = new ArrayDeque<>(exampleUrls);
        this.note = note;
        this.done = done;
        this.leak = leak;
        this.leakNote = leakNote;
        this.errorNote = errorNote;
        this.reflected = reflected;
        this.discovered = discovered;
        this.lastStatusCode = lastStatusCode;
        this.lastResponseSize = lastResponseSize;
        this.lastResponseContentType = lastResponseContentType;
        this.sampleRequest = sampleRequest == null ? "" : sampleRequest;
        this.sampleResponse = sampleResponse == null ? "" : sampleResponse;
    }

    public void update(NormalizedRequest request, HttpEvent event) {
        count++;
        lastSeen = event.getTimestamp();
        if (firstSeen == 0L) {
            firstSeen = event.getTimestamp();
        }
        addExample(event.getExampleUrl());
        for (String hint : request.getHints()) {
            addHint(hint);
        }
        for (String reason : request.getReasons()) {
            addReason(reason);
        }
        priority = highestPriority(priority, request.getPriority());
        if (request.getLeakNote() != null && !request.getLeakNote().isEmpty()) {
            leak = true;
            leakNote = request.getLeakNote();
        }
        if (request.getErrorNote() != null && !request.getErrorNote().isEmpty()) {
            errorNote = request.getErrorNote();
        }
        if (request.getHints().contains("Reflected")) {
            reflected = true;
        }
        if (event != null) {
            lastStatusCode = event.getResponseStatusCode();
            lastResponseSize = event.getResponseSizeBytes();
            lastResponseContentType = event.getResponseContentType();
            if (sampleRequest.isEmpty() && event.getRequestRaw() != null && !event.getRequestRaw().isEmpty()) {
                sampleRequest = event.getRequestRaw();
            }
            if (sampleResponse.isEmpty() && event.getResponseRaw() != null && !event.getResponseRaw().isEmpty()) {
                sampleResponse = event.getResponseRaw();
            }
        }
        invalidateCaches();
    }

    public void syncVulnColumns(List<String> columns) {
        LinkedHashMap<String, Boolean> next = new LinkedHashMap<>();
        if (columns != null) {
            for (String column : columns) {
                if (column == null || column.trim().isEmpty()) {
                    continue;
                }
                String name = column.trim();
                Boolean value = vulnChecks.get(name);
                next.put(name, value != null && value);
            }
        }
        vulnChecks.clear();
        vulnChecks.putAll(next);
    }

    private void addExample(String url) {
        if (url == null || url.isEmpty()) {
            return;
        }
        if (exampleUrls.contains(url)) {
            return;
        }
        if (exampleUrls.size() >= 5) {
            exampleUrls.removeFirst();
        }
        exampleUrls.addLast(url);
    }

    public void addHint(String hint) {
        if (hint == null || hint.isEmpty()) {
            return;
        }
        if (!hints.contains(hint)) {
            hints.add(hint);
        }
    }

    public void addReason(String reason) {
        if (reason == null || reason.isEmpty()) {
            return;
        }
        if (!reasons.contains(reason)) {
            reasons.add(reason);
        }
    }

    public GroupEntry copy() {
        return new GroupEntry(signature, method, functionPath, functionLabel, paramKeysSorted, hints, reasons, vulnChecks, priority,
                count, firstSeen, lastSeen, exampleUrls, note, done, leak, leakNote, errorNote, reflected, discovered,
                lastStatusCode, lastResponseSize, lastResponseContentType, sampleRequest, sampleResponse);
    }

    public String getSignature() {
        return signature;
    }

    public String getMethod() {
        return method;
    }

    public String getFunctionPath() {
        return functionPath;
    }

    public String getFunctionDisplay() {
        if (functionLabel == null || functionLabel.trim().isEmpty()) {
            return functionPath == null ? "" : functionPath;
        }
        return functionLabel;
    }

    public void setFunctionDisplay(String value) {
        if (value == null) {
            functionLabel = "";
        } else {
            functionLabel = value.trim();
        }
        invalidateSearchCache();
    }

    public String getNormalizedPath() {
        if (signature == null) {
            return "";
        }
        int first = signature.indexOf('|');
        if (first < 0) {
            return "";
        }
        int second = signature.indexOf('|', first + 1);
        if (second < 0 || second <= first + 1) {
            return "";
        }
        return signature.substring(first + 1, second);
    }

    public List<String> getParamKeysSorted() {
        return new ArrayList<>(paramKeysSorted);
    }

    public List<String> getHintList() {
        return new ArrayList<>(hints);
    }

    public List<String> getReasonList() {
        return new ArrayList<>(reasons);
    }

    public Map<String, Boolean> getVulnChecks() {
        return new LinkedHashMap<>(vulnChecks);
    }

    public boolean getVulnValue(String name) {
        if (name == null) {
            return false;
        }
        return Boolean.TRUE.equals(vulnChecks.get(name));
    }

    public void setVulnValue(String name, boolean value) {
        if (name == null || name.trim().isEmpty()) {
            return;
        }
        vulnChecks.put(name.trim(), value);
    }

    public String getHints() {
        if (hints.isEmpty()) {
            return "";
        }
        return String.join(" ", hints);
    }

    public String getReasons() {
        if (reasons.isEmpty()) {
            return "";
        }
        return String.join(" ", reasons);
    }

    public String getPriority() {
        return priority == null ? "LOW" : priority;
    }

    public int getCount() {
        return count;
    }

    public long getFirstSeen() {
        return firstSeen;
    }

    public long getLastSeen() {
        return lastSeen;
    }

    public List<String> getExampleUrls() {
        return new ArrayList<>(exampleUrls);
    }

    public String getExampleUrl() {
        if (exampleUrls.isEmpty()) {
            return "";
        }
        return exampleUrls.peekLast();
    }

    public String getCleanUrl(List<String> noiseParams) {
        String noiseKey = UrlUtils.noiseKey(noiseParams);
        if (!noiseKey.equals(cachedNoiseKey) || cachedCleanUrl.isEmpty()) {
            cachedNoiseKey = noiseKey;
            cachedCleanUrl = UrlUtils.cleanUrl(getExampleUrl(), noiseParams);
            cachedSearchClean = "";
            cachedSearchRaw = "";
        }
        return cachedCleanUrl;
    }

    public String getSearchText(List<String> noiseParams, boolean includeRawUrl) {
        String noiseKey = UrlUtils.noiseKey(noiseParams);
        if (!noiseKey.equals(cachedNoiseKey)) {
            cachedNoiseKey = noiseKey;
            cachedCleanUrl = "";
            cachedSearchClean = "";
            cachedSearchRaw = "";
        }
        if (includeRawUrl) {
            if (cachedSearchRaw == null || cachedSearchRaw.isEmpty()) {
                cachedSearchRaw = buildSearchText(noiseParams, true);
            }
            return cachedSearchRaw;
        }
        if (cachedSearchClean == null || cachedSearchClean.isEmpty()) {
            cachedSearchClean = buildSearchText(noiseParams, false);
        }
        return cachedSearchClean;
    }

    public String getNote() {
        return note == null ? "" : note;
    }

    public String getLeakNote() {
        return leakNote == null ? "" : leakNote;
    }

    public String getErrorNote() {
        return errorNote == null ? "" : errorNote;
    }

    public String getDisplayNote() {
        String base = getNote();
        StringBuilder sb = new StringBuilder();
        if (leakNote != null && !leakNote.isEmpty()) {
            sb.append(leakNote);
        }
        if (errorNote != null && !errorNote.isEmpty()) {
            if (sb.length() > 0) {
                sb.append(" ");
            }
            sb.append(errorNote);
        }
        if (base.isEmpty()) {
            return sb.toString();
        }
        if (sb.length() == 0) {
            return base;
        }
        return sb.append(" ").append(base).toString();
    }

    public void setNote(String note) {
        this.note = note == null ? "" : note;
        invalidateSearchCache();
    }

    public boolean isDone() {
        return done;
    }

    public void setDone(boolean done) {
        this.done = done;
    }

    public boolean isAnyTagged() {
        for (Boolean value : vulnChecks.values()) {
            if (Boolean.TRUE.equals(value)) {
                return true;
            }
        }
        return false;
    }

    public boolean isAnyChecked() {
        return done || isAnyTagged();
    }

    public boolean hasLeak() {
        return leak;
    }

    public boolean hasError() {
        return errorNote != null && !errorNote.isEmpty();
    }

    public boolean hasReflected() {
        return reflected;
    }

    public boolean isDiscovered() {
        return discovered;
    }

    public int getResponseStatusCode() {
        return lastStatusCode;
    }

    public int getResponseSizeBytes() {
        return lastResponseSize;
    }

    public String getResponseContentType() {
        return lastResponseContentType == null ? "" : lastResponseContentType;
    }

    public String getSampleRequest() {
        return sampleRequest == null ? "" : sampleRequest;
    }

    public String getSampleResponse() {
        return sampleResponse == null ? "" : sampleResponse;
    }

    public String getSource() {
        return discovered ? "Discovered" : "Observed";
    }

    public void setDiscovered(boolean discovered) {
        this.discovered = discovered;
        if (discovered) {
            addHint("Discovered");
        }
        invalidateSearchCache();
    }

    private void invalidateCaches() {
        cachedCleanUrl = "";
        cachedSearchClean = "";
        cachedSearchRaw = "";
    }

    private void invalidateSearchCache() {
        cachedSearchClean = "";
        cachedSearchRaw = "";
    }

    private String buildSearchText(List<String> noiseParams, boolean includeRawUrl) {
        String cleanUrl = getCleanUrl(noiseParams);
        StringBuilder sb = new StringBuilder();
        sb.append(getFunctionPath()).append(' ')
                .append(getFunctionDisplay()).append(' ')
                .append(cleanUrl).append(' ')
                .append(getHints()).append(' ')
                .append(getReasons()).append(' ')
                .append(getMethod()).append(' ')
                .append(getPriority()).append(' ')
                .append(getDisplayNote()).append(' ')
                .append(getSource()).append(' ')
                .append(getResponseStatusCode()).append(' ')
                .append(getResponseSizeBytes()).append(' ')
                .append(getResponseContentType());
        if (includeRawUrl) {
            sb.append(' ').append(getExampleUrl());
        }
        return sb.toString().toLowerCase();
    }

    private static String highestPriority(String current, String incoming) {
        int currentRank = priorityRank(current);
        int incomingRank = priorityRank(incoming);
        return incomingRank > currentRank ? incoming : current;
    }

    private static int priorityRank(String value) {
        if (value == null) {
            return 0;
        }
        switch (value.toUpperCase()) {
            case "HIGH":
                return 3;
            case "MED":
                return 2;
            default:
                return 1;
        }
    }

    public static GroupEntry fromSnapshot(ProjectState.ProjectGroup snapshot) {
        if (snapshot == null) {
            return null;
        }
        Map<String, Boolean> checks = new LinkedHashMap<>();
        if (snapshot.vulnChecks != null && !snapshot.vulnChecks.isEmpty()) {
            checks.putAll(snapshot.vulnChecks);
        } else {
            if (snapshot.authN) {
                checks.put("AuthN", true);
            }
            if (snapshot.authZ) {
                checks.put("AuthZ", true);
            }
            if (snapshot.idor) {
                checks.put("IDOR", true);
            }
            if (snapshot.inj) {
                checks.put("Inj", true);
            }
            if (snapshot.xss) {
                checks.put("XSS", true);
            }
            if (snapshot.upload) {
                checks.put("Upload", true);
            }
        }
        return new GroupEntry(snapshot.signature,
                snapshot.method,
                snapshot.functionPath,
                snapshot.functionLabel == null ? snapshot.functionPath : snapshot.functionLabel,
                snapshot.paramKeys,
                snapshot.hints,
                snapshot.reasons,
                checks,
                snapshot.priority,
                snapshot.count,
                snapshot.firstSeen,
                snapshot.lastSeen,
                new ArrayDeque<>(snapshot.exampleUrls),
                snapshot.note,
                snapshot.done,
                snapshot.leak,
                snapshot.leakNote,
                snapshot.errorNote,
                snapshot.reflected,
                snapshot.discovered,
                snapshot.lastStatusCode,
                snapshot.lastResponseSize,
                snapshot.lastResponseContentType,
                snapshot.sampleRequest,
                snapshot.sampleResponse);
    }
}
