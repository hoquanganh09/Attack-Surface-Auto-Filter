package burp;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

public class GroupStore {
    private final Map<String, GroupEntry> groups = new ConcurrentHashMap<>();
    private List<String> vulnColumns = new ArrayList<>();
    private static final Pattern DEFAULT_ACTION_PATTERN = Pattern.compile("(?i).*/(create|update|delete|upload|import|export|login|otp|logout|verify)(/.*|$)");

    public synchronized void clear() {
        groups.clear();
    }

    public synchronized void setVulnColumns(List<String> columns) {
        vulnColumns = columns == null ? new ArrayList<>() : new ArrayList<>(columns);
        for (GroupEntry entry : groups.values()) {
            entry.syncVulnColumns(vulnColumns);
        }
    }

    public synchronized void upsert(NormalizedRequest request, HttpEvent event) {
        if (request == null) {
            return;
        }
        GroupEntry entry = groups.get(request.getSignature());
        if (entry == null) {
            entry = new GroupEntry(request, event, vulnColumns);
            groups.put(request.getSignature(), entry);
        } else {
            entry.syncVulnColumns(vulnColumns);
            entry.update(request, event);
        }
    }

    public synchronized void upsertDiscovered(String method, String path) {
        if (method == null || path == null) {
            return;
        }
        String normalizedPath = Normalizer.normalizePathOnly(path);
        String signature = method.toUpperCase() + "|" + normalizedPath + "|";
        GroupEntry entry = groups.get(signature);
        if (entry == null) {
            NormalizedRequest request = new NormalizedRequest(signature, method.toUpperCase(), normalizedPath,
                    Normalizer.deriveFunctionGroup(normalizedPath, DEFAULT_ACTION_PATTERN),
                    java.util.Collections.<String>emptyList(),
                    java.util.Collections.singletonList("Discovered"),
                    java.util.Collections.singletonList("DISCOVERED"),
                    "LOW",
                    null,
                    null);
            HttpEvent event = new HttpEvent(System.currentTimeMillis(), method.toUpperCase(), normalizedPath, "",
                    "", "", "", 0, 0, "", "", "", normalizedPath);
            entry = new GroupEntry(request, event, vulnColumns);
            entry.setDiscovered(true);
            groups.put(signature, entry);
        } else {
            entry.syncVulnColumns(vulnColumns);
            entry.setDiscovered(true);
        }
    }

    public synchronized List<GroupEntry> snapshot() {
        List<GroupEntry> list = new ArrayList<>();
        for (GroupEntry entry : groups.values()) {
            list.add(entry);
        }
        return list;
    }

    public synchronized void replaceAll(List<GroupEntry> entries) {
        groups.clear();
        if (entries == null) {
            return;
        }
        for (GroupEntry entry : entries) {
            if (entry != null) {
                entry.syncVulnColumns(vulnColumns);
                groups.put(entry.getSignature(), entry);
            }
        }
    }

    public synchronized int removeByNoisePath(String pathContains) {
        if (pathContains == null || pathContains.trim().isEmpty()) {
            return 0;
        }
        String needle = pathContains.trim().toLowerCase();
        int removed = 0;
        Iterator<Map.Entry<String, GroupEntry>> iterator = groups.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<String, GroupEntry> entry = iterator.next();
            GroupEntry group = entry.getValue();
            if (group == null) {
                continue;
            }
            String path = group.getNormalizedPath();
            if (path != null && path.toLowerCase().contains(needle)) {
                iterator.remove();
                removed++;
            }
        }
        return removed;
    }

    public synchronized int removeByNoiseParam(String paramKey) {
        if (paramKey == null || paramKey.trim().isEmpty()) {
            return 0;
        }
        String needle = paramKey.trim().toLowerCase();
        int removed = 0;
        Iterator<Map.Entry<String, GroupEntry>> iterator = groups.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<String, GroupEntry> entry = iterator.next();
            GroupEntry group = entry.getValue();
            if (group == null) {
                continue;
            }
            List<String> keys = group.getParamKeysSorted();
            boolean match = false;
            for (String key : keys) {
                if (key != null && key.trim().toLowerCase().equals(needle)) {
                    match = true;
                    break;
                }
            }
            if (match) {
                iterator.remove();
                removed++;
            }
        }
        return removed;
    }
}
