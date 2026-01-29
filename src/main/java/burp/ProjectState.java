package burp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class ProjectState {
    public int version = 1;
    public long savedAt;
    public Config config;
    public List<ProjectGroup> groups = new ArrayList<>();

    public static ProjectState fromEntries(List<GroupEntry> entries, Config config) {
        ProjectState state = new ProjectState();
        state.savedAt = System.currentTimeMillis();
        state.config = config;
        if (entries == null) {
            return state;
        }
        for (GroupEntry entry : entries) {
            if (entry == null) {
                continue;
            }
            ProjectGroup group = new ProjectGroup();
            group.signature = entry.getSignature();
            group.method = entry.getMethod();
            group.functionPath = entry.getFunctionPath();
            group.functionLabel = entry.getFunctionDisplay();
            group.paramKeys = entry.getParamKeysSorted();
            group.hints = entry.getHintList();
            group.reasons = entry.getReasonList();
            group.vulnChecks = entry.getVulnChecks();
            group.priority = entry.getPriority();
            group.count = entry.getCount();
            group.firstSeen = entry.getFirstSeen();
            group.lastSeen = entry.getLastSeen();
            group.exampleUrls = entry.getExampleUrls();
            group.note = entry.getNote();
            group.done = entry.isDone();
            group.leak = entry.hasLeak();
            group.leakNote = entry.getLeakNote();
            group.errorNote = entry.getErrorNote();
            group.reflected = entry.hasReflected();
            group.discovered = entry.isDiscovered();
            group.lastStatusCode = entry.getResponseStatusCode();
            group.lastResponseSize = entry.getResponseSizeBytes();
            group.lastResponseContentType = entry.getResponseContentType();
            group.sampleRequest = entry.getSampleRequest();
            group.sampleResponse = entry.getSampleResponse();
            state.groups.add(group);
        }
        return state;
    }

    public List<GroupEntry> toEntries() {
        List<GroupEntry> entries = new ArrayList<>();
        if (groups == null) {
            return entries;
        }
        for (ProjectGroup group : groups) {
            GroupEntry entry = GroupEntry.fromSnapshot(group);
            if (entry != null) {
                entries.add(entry);
            }
        }
        return entries;
    }

    public static class ProjectGroup {
        public String signature;
        public String method;
        public String functionPath;
        public String functionLabel;
        public List<String> paramKeys = new ArrayList<>();
        public List<String> hints = new ArrayList<>();
        public List<String> reasons = new ArrayList<>();
        public Map<String, Boolean> vulnChecks = new LinkedHashMap<>();
        public String priority;
        public int count;
        public long firstSeen;
        public long lastSeen;
        public List<String> exampleUrls = new ArrayList<>();
        public String note;
        // Legacy fields kept for backward compatibility with old .asaf files.
        public boolean authN;
        public boolean authZ;
        public boolean idor;
        public boolean inj;
        public boolean xss;
        public boolean upload;
        public boolean done;
        public boolean leak;
        public String leakNote;
        public String errorNote;
        public boolean reflected;
        public boolean discovered;
        public int lastStatusCode;
        public int lastResponseSize;
        public String lastResponseContentType;
        public String sampleRequest;
        public String sampleResponse;
    }
}
