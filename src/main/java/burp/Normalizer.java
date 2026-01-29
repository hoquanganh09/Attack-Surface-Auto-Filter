package burp;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Normalizer {
    private static final Pattern NUM_PATTERN = Pattern.compile("^\\d+$");
    private static final Pattern UUID_PATTERN = Pattern.compile("^[0-9a-fA-F-]{36}$");
    private static final Pattern TOKEN_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{16,}$");
    private static final Pattern MULTIPART_NAME = Pattern.compile("name=\"([^\"]+)\"");
    private static final Pattern AUTH_PATTERN = Pattern.compile("(?i).*/(login|logout|reset|otp|admin|role|permission)(/.*|$)");
    private static final Pattern FILE_PATTERN = Pattern.compile("(?i).*/(upload|download|export|import)(/.*|$)");
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper();

    private Normalizer() {
    }

    public static NormalizedRequest normalize(HttpEvent event, CompiledConfig cfg) {
        if (event == null) {
            return null;
        }

        String normalizedPath = normalizePath(event.getPath());
        if (cfg.staticPathPattern.matcher(normalizedPath).find()) {
            return null;
        }
        if (isNoisePath(normalizedPath, cfg)) {
            return null;
        }

        String functionPath = deriveFunctionGroup(normalizedPath, cfg.actionKeywordPattern);

        ParamResult queryParams = parseParams(event.getQuery(), cfg);
        ParamResult bodyParams = parseBody(event.getBody(), event.getRequestContentType(), cfg);

        boolean hasParams = queryParams.hasNonNoise || bodyParams.hasNonNoise;
        boolean actionMatch = cfg.actionKeywordPattern.matcher(normalizedPath).find();
        boolean methodWrite = isWriteMethod(event.getMethod());
        boolean authMatch = AUTH_PATTERN.matcher(normalizedPath).find();
        boolean fileMatch = FILE_PATTERN.matcher(normalizedPath).find();
        boolean idSegment = normalizedPath.contains("{num}") || normalizedPath.contains("{uuid}");

        List<String> mergedKeys = mergeKeys(queryParams.keys, bodyParams.keys);
        Collections.sort(mergedKeys);

        Set<String> hints = new LinkedHashSet<>(buildHints(mergedKeys, cfg));
        ReflectionResult reflection = checkReflection(event.getResponseBody(), queryParams.values, bodyParams.values, cfg);
        if (reflection.reflected) {
            hints.add("Reflected");
        }

        ErrorResult errorResult = scanErrors(event.getResponseBody(), cfg);
        if (errorResult.errorFound) {
            hints.add("Error");
        }

        String leakNote = scanSensitive(event.getResponseBody(), cfg);

        boolean keep = hasParams || methodWrite || actionMatch || authMatch || fileMatch || idSegment
                || reflection.reflected || errorResult.errorFound || leakNote != null;
        if (!keep) {
            return null;
        }

        String method = safeUpper(event.getMethod());
        String signature = buildSignature(method, normalizedPath, mergedKeys);

        List<String> reasons = buildReasons(hasParams, methodWrite, actionMatch, authMatch, fileMatch,
                idSegment, reflection.reflected, errorResult.errorFound, leakNote != null);
        String priority = computePriority(hasParams, methodWrite, actionMatch, authMatch, fileMatch, idSegment,
                reflection.reflected, errorResult.errorFound, leakNote != null);

        return new NormalizedRequest(signature, method, normalizedPath, functionPath, mergedKeys,
                new ArrayList<>(hints), reasons, priority, leakNote, errorResult.note);
    }

    public static String normalizePathOnly(String path) {
        return normalizePath(path);
    }

    public static String deriveFunctionGroup(String normalizedPath, Pattern actionPattern) {
        if (normalizedPath == null || normalizedPath.isEmpty() || "/".equals(normalizedPath)) {
            return "/";
        }
        String[] segments = normalizedPath.split("/");
        int actionIndex = -1;
        if (actionPattern != null) {
            for (int i = 0; i < segments.length; i++) {
                String segment = segments[i];
                if (segment.isEmpty()) {
                    continue;
                }
                if (actionPattern.matcher("/" + segment).find()) {
                    actionIndex = i;
                    break;
                }
            }
        }
        if (actionIndex > 1) {
            return buildPath(segments, actionIndex - 1);
        }
        int start = 1;
        int count = 2;
        if (segments.length > 2 && isVersionSegment(segments[1])) {
            count = 3;
        }
        return buildPath(segments, Math.min(start + count - 1, segments.length - 1));
    }

    private static boolean isWriteMethod(String method) {
        if (method == null) {
            return false;
        }
        String upper = method.toUpperCase();
        return "POST".equals(upper) || "PUT".equals(upper) || "PATCH".equals(upper) || "DELETE".equals(upper);
    }

    private static boolean isVersionSegment(String segment) {
        if (segment == null) {
            return false;
        }
        String lower = segment.toLowerCase();
        return "api".equals(lower) || lower.matches("v\\d+");
    }

    private static String buildPath(String[] segments, int lastIndex) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i <= lastIndex && i < segments.length; i++) {
            String segment = segments[i];
            if (segment == null || segment.isEmpty()) {
                continue;
            }
            sb.append('/').append(segment);
        }
        if (sb.length() == 0) {
            return "/";
        }
        return sb.toString();
    }

    private static boolean isNoisePath(String normalizedPath, CompiledConfig cfg) {
        if (normalizedPath == null || normalizedPath.isEmpty()) {
            return false;
        }
        if (cfg.noisePathContainsLower == null || cfg.noisePathContainsLower.isEmpty()) {
            return false;
        }
        String lower = normalizedPath.toLowerCase();
        for (String needle : cfg.noisePathContainsLower) {
            if (needle == null || needle.isEmpty()) {
                continue;
            }
            if (lower.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> buildHints(List<String> keys, CompiledConfig cfg) {
        if (keys == null || keys.isEmpty() || cfg.heuristicRules.isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> hints = new LinkedHashSet<>();
        for (String key : keys) {
            for (CompiledConfig.HeuristicRule rule : cfg.heuristicRules) {
                if (rule.pattern.matcher(key).find()) {
                    hints.add(rule.hint);
                }
            }
        }
        return new ArrayList<>(hints);
    }

    private static ReflectionResult checkReflection(String body,
                                                    List<String> queryValues,
                                                    List<String> bodyValues,
                                                    CompiledConfig cfg) {
        if (!cfg.reflectionScan) {
            return new ReflectionResult(false);
        }
        if (body == null || body.isEmpty()) {
            return new ReflectionResult(false);
        }
        List<String> values = mergeValues(queryValues, bodyValues);
        int checked = 0;
        for (String value : values) {
            if (value.length() <= 3) {
                continue;
            }
            if (value.length() > 200) {
                continue;
            }
            if (body.contains(value)) {
                return new ReflectionResult(true);
            }
            checked++;
            if (checked >= 20) {
                break;
            }
        }
        return new ReflectionResult(false);
    }

    private static List<String> buildReasons(boolean hasParams,
                                             boolean methodWrite,
                                             boolean actionMatch,
                                             boolean authMatch,
                                             boolean fileMatch,
                                             boolean idSegment,
                                             boolean reflected,
                                             boolean errorFound,
                                             boolean leakFound) {
        List<String> reasons = new ArrayList<>();
        if (hasParams) {
            reasons.add("PARAM");
        }
        if (methodWrite) {
            reasons.add("MUTATE");
        }
        if (actionMatch) {
            reasons.add("ACTION");
        }
        if (authMatch) {
            reasons.add("AUTH");
        }
        if (fileMatch) {
            reasons.add("FILE");
        }
        if (idSegment) {
            reasons.add("ID-PATH");
        }
        if (reflected) {
            reasons.add("REFLECTED");
        }
        if (errorFound) {
            reasons.add("ERROR");
        }
        if (leakFound) {
            reasons.add("LEAK");
        }
        return reasons;
    }

    private static String computePriority(boolean hasParams,
                                          boolean methodWrite,
                                          boolean actionMatch,
                                          boolean authMatch,
                                          boolean fileMatch,
                                          boolean idSegment,
                                          boolean reflected,
                                          boolean errorFound,
                                          boolean leakFound) {
        if (actionMatch && (idSegment || hasParams)) {
            return "HIGH";
        }
        if (authMatch || fileMatch || methodWrite || actionMatch) {
            return "MED";
        }
        if (reflected || errorFound || leakFound || hasParams) {
            return "LOW";
        }
        return "LOW";
    }

    private static ErrorResult scanErrors(String body, CompiledConfig cfg) {
        if (!cfg.enableResponseBodyScan) {
            return new ErrorResult(false, null);
        }
        if (body == null || body.isEmpty()) {
            return new ErrorResult(false, null);
        }
        for (Pattern pattern : cfg.errorPatterns) {
            Matcher matcher = pattern.matcher(body);
            if (matcher.find()) {
                int start = Math.max(0, matcher.start() - 40);
                int end = Math.min(body.length(), matcher.end() + 60);
                String snippet = body.substring(start, end).replaceAll("\\s+", " ");
                return new ErrorResult(true, "[ERROR] " + snippet.trim());
            }
        }
        return new ErrorResult(false, null);
    }

    private static String scanSensitive(String body, CompiledConfig cfg) {
        if (!cfg.enableResponseBodyScan) {
            return null;
        }
        if (body == null || body.isEmpty()) {
            return null;
        }
        for (CompiledConfig.SensitiveRule rule : cfg.sensitiveRules) {
            if (rule.pattern.matcher(body).find()) {
                return "[LEAK] " + rule.label + " found";
            }
        }
        return null;
    }

    private static List<String> mergeKeys(List<String> left, List<String> right) {
        if ((left == null || left.isEmpty()) && (right == null || right.isEmpty())) {
            return new ArrayList<>();
        }
        Set<String> seen = new HashSet<>();
        List<String> merged = new ArrayList<>();
        if (left != null) {
            for (String key : left) {
                if (seen.add(key)) {
                    merged.add(key);
                }
            }
        }
        if (right != null) {
            for (String key : right) {
                if (seen.add(key)) {
                    merged.add(key);
                }
            }
        }
        return merged;
    }

    private static List<String> mergeValues(List<String> left, List<String> right) {
        Set<String> seen = new LinkedHashSet<>();
        if (left != null) {
            seen.addAll(left);
        }
        if (right != null) {
            seen.addAll(right);
        }
        return new ArrayList<>(seen);
    }

    private static String buildSignature(String method, String normalizedPath, List<String> paramKeys) {
        StringBuilder sb = new StringBuilder();
        sb.append(method == null ? "" : method);
        sb.append('|');
        sb.append(normalizedPath == null ? "" : normalizedPath);
        sb.append('|');
        if (paramKeys != null && !paramKeys.isEmpty()) {
            for (int i = 0; i < paramKeys.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                sb.append(paramKeys.get(i));
            }
        }
        return sb.toString();
    }

    private static String safeUpper(String value) {
        return value == null ? "" : value.toUpperCase();
    }

    private static String normalizePath(String path) {
        String decoded = percentDecode(path == null ? "" : path);
        if (decoded.isEmpty()) {
            decoded = "/";
        }
        if (decoded.length() > 1) {
            while (decoded.endsWith("/") && decoded.length() > 1) {
                decoded = decoded.substring(0, decoded.length() - 1);
            }
        }

        if ("/".equals(decoded)) {
            return "/";
        }

        String[] segments = decoded.split("/");
        StringBuilder normalized = new StringBuilder();
        for (String segment : segments) {
            if (segment.isEmpty()) {
                continue;
            }
            String replaced = segment;
            if (NUM_PATTERN.matcher(segment).matches()) {
                replaced = "{num}";
            } else if (UUID_PATTERN.matcher(segment).matches()) {
                replaced = "{uuid}";
            } else if (isTokenSegment(segment)) {
                replaced = "{token}";
            }
            normalized.append('/').append(replaced);
        }
        if (normalized.length() == 0) {
            normalized.append('/');
        }
        return normalized.toString();
    }

    private static boolean isTokenSegment(String segment) {
        if (segment == null) {
            return false;
        }
        if (!TOKEN_PATTERN.matcher(segment).matches()) {
            return false;
        }
        boolean hasLetter = false;
        boolean hasDigit = false;
        for (int i = 0; i < segment.length(); i++) {
            char c = segment.charAt(i);
            if (Character.isLetter(c)) {
                hasLetter = true;
            } else if (Character.isDigit(c)) {
                hasDigit = true;
            }
            if (hasLetter && hasDigit) {
                return true;
            }
        }
        return false;
    }

    private static ParamResult parseParams(String query, CompiledConfig cfg) {
        if (query == null || query.isEmpty()) {
            return new ParamResult(Collections.<String>emptyList(), Collections.<String>emptyList(), false);
        }
        String[] pairs = query.split("&");
        List<String> keys = new ArrayList<>();
        List<String> values = new ArrayList<>();
        boolean hasNonNoise = false;
        Set<String> seen = new HashSet<>();

        for (String pair : pairs) {
            if (pair.isEmpty()) {
                continue;
            }
            String key = pair;
            String value = "";
            int idx = pair.indexOf('=');
            if (idx >= 0) {
                key = pair.substring(0, idx);
                value = pair.substring(idx + 1);
            }
            if (key.isEmpty()) {
                continue;
            }
            key = decode(key);
            String keyLower = key.toLowerCase();
            if (isNoiseParam(keyLower, cfg)) {
                continue;
            }
            if (seen.add(key)) {
                keys.add(key);
            }
            String decodedValue = decode(value);
            if (!decodedValue.isEmpty()) {
                values.add(decodedValue);
            }
            hasNonNoise = true;
        }

        return new ParamResult(Collections.unmodifiableList(keys), Collections.unmodifiableList(values), hasNonNoise);
    }

    private static ParamResult parseBody(String body, String contentType, CompiledConfig cfg) {
        if (body == null || body.trim().isEmpty()) {
            return new ParamResult(Collections.<String>emptyList(), Collections.<String>emptyList(), false);
        }

        String trimmed = body.trim();
        if ("{}".equals(trimmed) || "[]".equals(trimmed)) {
            return new ParamResult(Collections.<String>emptyList(), Collections.<String>emptyList(), false);
        }

        String lowerType = contentType == null ? "" : contentType.toLowerCase();
        if (lowerType.contains("application/x-www-form-urlencoded")) {
            return parseParams(trimmed, cfg);
        }

        if (lowerType.contains("multipart/form-data")) {
            List<String> keys = new ArrayList<>();
            Set<String> seen = new HashSet<>();
            boolean hasNonNoise = false;
            Matcher matcher = MULTIPART_NAME.matcher(body);
            while (matcher.find()) {
                String key = matcher.group(1);
                if (key == null || key.isEmpty()) {
                    continue;
                }
                String keyLower = key.toLowerCase();
                if (isNoiseParam(keyLower, cfg)) {
                    continue;
                }
                if (seen.add(key)) {
                    keys.add(key);
                }
                hasNonNoise = true;
            }
            return new ParamResult(Collections.unmodifiableList(keys), Collections.<String>emptyList(), hasNonNoise);
        }

        if (lowerType.contains("json")) {
            if (trimmed.length() > 20000) {
                return new ParamResult(Collections.singletonList("json"), Collections.<String>emptyList(), true);
            }
            try {
                Object value = JSON_MAPPER.readValue(trimmed, Object.class);
                JsonCollectResult result = collectJson(value, cfg);
                return new ParamResult(result.keys, result.values, result.hasNonNoise);
            } catch (Exception ignored) {
                return new ParamResult(Collections.singletonList("json"), Collections.<String>emptyList(), true);
            }
        }

        return new ParamResult(Collections.singletonList("body"), Collections.<String>emptyList(), true);
    }

    private static JsonCollectResult collectJson(Object value, CompiledConfig cfg) {
        List<String> keys = new ArrayList<>();
        List<String> values = new ArrayList<>();
        boolean hasNonNoise = false;
        if (value instanceof java.util.Map) {
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> map = (java.util.Map<String, Object>) value;
            for (java.util.Map.Entry<String, Object> entry : map.entrySet()) {
                String key = entry.getKey();
                if (key == null || key.isEmpty()) {
                    continue;
                }
                String keyLower = key.toLowerCase();
                if (isNoiseParam(keyLower, cfg)) {
                    continue;
                }
                keys.add(key);
                hasNonNoise = true;
                appendJsonValues(entry.getValue(), values);
            }
        } else if (value instanceof java.util.List) {
            @SuppressWarnings("unchecked")
            java.util.List<Object> list = (java.util.List<Object>) value;
            for (Object item : list) {
                appendJsonValues(item, values);
            }
            hasNonNoise = true;
        } else if (value != null) {
            values.add(value.toString());
            hasNonNoise = true;
        }
        return new JsonCollectResult(Collections.unmodifiableList(keys), Collections.unmodifiableList(values), hasNonNoise);
    }

    private static void appendJsonValues(Object value, List<String> values) {
        if (value == null) {
            return;
        }
        if (value instanceof java.util.Map) {
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> map = (java.util.Map<String, Object>) value;
            for (Object v : map.values()) {
                appendJsonValues(v, values);
            }
            return;
        }
        if (value instanceof java.util.List) {
            @SuppressWarnings("unchecked")
            java.util.List<Object> list = (java.util.List<Object>) value;
            for (Object v : list) {
                appendJsonValues(v, values);
            }
            return;
        }
        values.add(String.valueOf(value));
    }

    private static boolean isNoiseParam(String keyLower, CompiledConfig cfg) {
        if (keyLower.startsWith("utm_")) {
            return true;
        }
        return cfg.noiseParamExactLower.contains(keyLower);
    }

    private static String percentDecode(String input) {
        if (input == null || input.indexOf('%') < 0) {
            return input == null ? "" : input;
        }
        StringBuilder sb = new StringBuilder();
        byte[] buffer = new byte[input.length()];
        int bufferCount = 0;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '%' && i + 2 < input.length()) {
                int hi = hexValue(input.charAt(i + 1));
                int lo = hexValue(input.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    buffer[bufferCount++] = (byte) ((hi << 4) + lo);
                    i += 2;
                    continue;
                }
            }
            if (bufferCount > 0) {
                sb.append(new String(buffer, 0, bufferCount, StandardCharsets.UTF_8));
                bufferCount = 0;
            }
            sb.append(c);
        }
        if (bufferCount > 0) {
            sb.append(new String(buffer, 0, bufferCount, StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    private static String decode(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        try {
            return URLDecoder.decode(input, StandardCharsets.UTF_8.name());
        } catch (Exception ex) {
            return input;
        }
    }

    private static int hexValue(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return 10 + (c - 'a');
        }
        if (c >= 'A' && c <= 'F') {
            return 10 + (c - 'A');
        }
        return -1;
    }

    private static class ParamResult {
        private final List<String> keys;
        private final List<String> values;
        private final boolean hasNonNoise;

        private ParamResult(List<String> keys, List<String> values, boolean hasNonNoise) {
            this.keys = keys;
            this.values = values;
            this.hasNonNoise = hasNonNoise;
        }
    }

    private static class JsonCollectResult {
        private final List<String> keys;
        private final List<String> values;
        private final boolean hasNonNoise;

        private JsonCollectResult(List<String> keys, List<String> values, boolean hasNonNoise) {
            this.keys = keys;
            this.values = values;
            this.hasNonNoise = hasNonNoise;
        }
    }

    private static class ReflectionResult {
        private final boolean reflected;

        private ReflectionResult(boolean reflected) {
            this.reflected = reflected;
        }
    }

    private static class ErrorResult {
        private final boolean errorFound;
        private final String note;

        private ErrorResult(boolean errorFound, String note) {
            this.errorFound = errorFound;
            this.note = note;
        }
    }
}
