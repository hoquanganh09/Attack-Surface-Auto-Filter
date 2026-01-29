package burp;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public final class SwaggerParser {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private SwaggerParser() {
    }

    public static List<DiscoveredEndpoint> parse(String body) {
        if (body == null || body.trim().isEmpty()) {
            return new ArrayList<>();
        }
        String trimmed = body.trim();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            return parseJson(trimmed);
        }
        return parseYaml(trimmed);
    }

    private static List<DiscoveredEndpoint> parseJson(String body) {
        List<DiscoveredEndpoint> endpoints = new ArrayList<>();
        try {
            Object root = MAPPER.readValue(body, Object.class);
            if (!(root instanceof Map)) {
                return endpoints;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) root;
            Object pathsObj = map.get("paths");
            if (!(pathsObj instanceof Map)) {
                return endpoints;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> paths = (Map<String, Object>) pathsObj;
            for (Map.Entry<String, Object> entry : paths.entrySet()) {
                String path = entry.getKey();
                if (!(entry.getValue() instanceof Map)) {
                    continue;
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> methods = (Map<String, Object>) entry.getValue();
                for (String method : methods.keySet()) {
                    if (isHttpMethod(method)) {
                        endpoints.add(new DiscoveredEndpoint(method.toUpperCase(Locale.ROOT), path));
                    }
                }
            }
        } catch (Exception ignored) {
            return endpoints;
        }
        return endpoints;
    }

    private static List<DiscoveredEndpoint> parseYaml(String body) {
        List<DiscoveredEndpoint> endpoints = new ArrayList<>();
        String[] lines = body.split("\n");
        String currentPath = null;
        for (String line : lines) {
            if (line.trim().isEmpty()) {
                continue;
            }
            if (line.trim().startsWith("/")) {
                int idx = line.indexOf(':');
                if (idx > 0) {
                    currentPath = line.substring(0, idx).trim();
                }
                continue;
            }
            if (currentPath == null) {
                continue;
            }
            String trimmed = line.trim();
            int idx = trimmed.indexOf(':');
            if (idx > 0) {
                String method = trimmed.substring(0, idx).trim();
                if (isHttpMethod(method)) {
                    endpoints.add(new DiscoveredEndpoint(method.toUpperCase(Locale.ROOT), currentPath));
                }
            }
        }
        return endpoints;
    }

    private static boolean isHttpMethod(String method) {
        if (method == null) {
            return false;
        }
        switch (method.toLowerCase(Locale.ROOT)) {
            case "get":
            case "post":
            case "put":
            case "delete":
            case "patch":
            case "options":
            case "head":
                return true;
            default:
                return false;
        }
    }
}
