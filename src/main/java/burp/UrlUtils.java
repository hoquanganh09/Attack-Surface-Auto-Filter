package burp;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public final class UrlUtils {
    private UrlUtils() {
    }

    public static String noiseKey(List<String> noiseParams) {
        if (noiseParams == null || noiseParams.isEmpty()) {
            return "";
        }
        List<String> values = new ArrayList<>();
        for (String raw : noiseParams) {
            if (raw == null) {
                continue;
            }
            String trimmed = raw.trim().toLowerCase();
            if (!trimmed.isEmpty()) {
                values.add(trimmed);
            }
        }
        values.sort(String::compareTo);
        return String.join("|", values);
    }

    public static String cleanUrl(String rawUrl, List<String> noiseParams) {
        if (rawUrl == null || rawUrl.isEmpty()) {
            return "";
        }
        int hashIndex = rawUrl.indexOf('#');
        String fragment = hashIndex >= 0 ? rawUrl.substring(hashIndex) : "";
        String main = hashIndex >= 0 ? rawUrl.substring(0, hashIndex) : rawUrl;

        int qIndex = main.indexOf('?');
        if (qIndex < 0) {
            return rawUrl;
        }
        String base = main.substring(0, qIndex);
        String query = main.substring(qIndex + 1);
        if (query.isEmpty()) {
            return base + fragment;
        }

        List<String> kept = new ArrayList<>();
        String[] parts = query.split("&");
        for (String part : parts) {
            if (part == null || part.isEmpty()) {
                continue;
            }
            String key = part;
            int eqIndex = part.indexOf('=');
            if (eqIndex >= 0) {
                key = part.substring(0, eqIndex);
            }
            String decodedKey = decode(key);
            if (isNoiseKey(decodedKey, noiseParams)) {
                continue;
            }
            kept.add(part);
        }

        if (kept.isEmpty()) {
            return base + fragment;
        }
        return base + "?" + String.join("&", kept) + fragment;
    }

    private static boolean isNoiseKey(String key, List<String> noiseParams) {
        if (key == null) {
            return false;
        }
        String lower = key.trim().toLowerCase();
        if (lower.startsWith("utm_")) {
            return true;
        }
        if (noiseParams == null || noiseParams.isEmpty()) {
            return false;
        }
        for (String raw : noiseParams) {
            if (raw == null) {
                continue;
            }
            String trimmed = raw.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String param = trimmed.toLowerCase();
            if (param.endsWith("*")) {
                String prefix = param.substring(0, param.length() - 1);
                if (!prefix.isEmpty() && lower.startsWith(prefix)) {
                    return true;
                }
            } else if (param.equals(lower)) {
                return true;
            }
        }
        return false;
    }

    private static String decode(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8.name());
        } catch (Exception ex) {
            return value;
        }
    }
}
