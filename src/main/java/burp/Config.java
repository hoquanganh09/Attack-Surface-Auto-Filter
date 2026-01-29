package burp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class Config {
    public List<String> hostAllowlist;
    public List<String> noiseParams;
    public List<String> noisePathContains;
    public List<String> vulnColumns;
    public String actionKeywords;
    public List<HeuristicRule> heuristicRules;
    public List<String> sensitiveRegex;
    public Boolean reflectionScan;
    public List<String> errorKeywords;
    public List<TechSignature> techSignatures;
    public Boolean autoImportSwagger;
    public Options options;
    public UiState uiState;

    public Config() {
    }

    public static Config defaultConfig() {
        Config config = new Config();
        config.hostAllowlist = new ArrayList<>();
        config.noiseParams = new ArrayList<>();
        config.noiseParams.add("_");
        config.noiseParams.add("_json");
        config.noiseParams.add("inlineList");
        config.noiseParams.add("inlineLogin");
        config.noiseParams.add("reloadCsrfToken");
        config.noiseParams.add("_ajax");
        config.noiseParams.add("ajax");
        config.noiseParams.add("nonce");
        config.noiseParams.add("cacheBust");
        config.noiseParams.add("time");
        config.noiseParams.add("timestamp");
        config.noiseParams.add("utm_source");
        config.noiseParams.add("utm_medium");
        config.noiseParams.add("utm_campaign");

        config.noisePathContains = new ArrayList<>();
        config.noisePathContains.add("/features/");
        config.noisePathContains.add("/widgets/");
        config.noisePathContains.add("/customize-layout/");
        config.noisePathContains.add("/gettabcount");
        config.noisePathContains.add("/app/helpers/");
        config.noisePathContains.add("/app/autofill/");

        config.vulnColumns = new ArrayList<>();
        config.vulnColumns.add("AuthN");
        config.vulnColumns.add("AuthZ");
        config.vulnColumns.add("IDOR");
        config.vulnColumns.add("Inj");
        config.vulnColumns.add("XSS");
        config.vulnColumns.add("Upload");

        config.actionKeywords = "(?i).*/(create|update|delete|upload|import|export|login|otp|logout|verify)(/.*|$)";

        config.heuristicRules = new ArrayList<>();
        config.heuristicRules.add(new HeuristicRule("redirect|url|next|dest|go|return", "?Redirect"));
        config.heuristicRules.add(new HeuristicRule("file|path|doc|report|root|include", "?LFI"));
        config.heuristicRules.add(new HeuristicRule("uri|webhook|callback|api_url", "?SSRF"));
        config.heuristicRules.add(new HeuristicRule("query|sql|search|filter|order|sort", "?SQLi"));
        config.heuristicRules.add(new HeuristicRule("cmd|exec|command|ping|query", "?RCE"));
        config.heuristicRules.add(new HeuristicRule("admin|role|user_id", "?PrivEsc"));

        config.sensitiveRegex = new ArrayList<>();
        config.sensitiveRegex.add("(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}");
        config.sensitiveRegex.add("-----BEGIN PRIVATE KEY-----");
        config.sensitiveRegex.add("AKIA[0-9A-Z]{16}");
        config.sensitiveRegex.add("AIza[0-9A-Za-z\\-_]{35}");
        config.sensitiveRegex.add("(?i)\\\"(password|token)\\\"\\s*:\\s*\\\"[^\\\"]+\\\"");

        config.reflectionScan = true;
        config.errorKeywords = new ArrayList<>();
        config.errorKeywords.add("SQL syntax");
        config.errorKeywords.add("ORA-");
        config.errorKeywords.add("Warning:");
        config.errorKeywords.add("Fatal error");
        config.errorKeywords.add("stack trace");
        config.errorKeywords.add("NullPointerException");
        config.errorKeywords.add("syntax error");

        config.techSignatures = new ArrayList<>();
        config.techSignatures.add(new TechSignature("(?i)php", "PHP"));
        config.techSignatures.add(new TechSignature("(?i)jsp|jsessionid|java", "Java"));
        config.techSignatures.add(new TechSignature("(?i)asp\\.net|aspx", "ASP.NET"));
        config.techSignatures.add(new TechSignature("(?i)nginx", "Nginx"));
        config.techSignatures.add(new TechSignature("(?i)apache", "Apache"));
        config.techSignatures.add(new TechSignature("(?i)express|node", "Node.js"));

        config.autoImportSwagger = false;

        config.options = new Options();
        config.options.onlyInScope = false;
        config.options.enableScannerTraffic = false;
        config.options.enableResponseBodyScan = true;

        config.uiState = new UiState();
        config.uiState.hiddenColumns = new ArrayList<>(Arrays.asList(
                "Status", "Size", "Type", "Priority", "Source", "Reason", "URL (Raw)", "Hints"
        ));
        config.uiState.compactView = false;
        config.uiState.filters = new UiFilters();
        config.uiState.exportColumns = new ArrayList<>();
        config.uiState.exportPresets = new LinkedHashMap<>();
        return config;
    }

    public void normalize() {
        if (hostAllowlist == null) {
            hostAllowlist = new ArrayList<>();
        }
        if (noiseParams == null) {
            noiseParams = new ArrayList<>();
        }
        if (noisePathContains == null) {
            noisePathContains = new ArrayList<>();
        }
        if (vulnColumns == null || vulnColumns.isEmpty()) {
            vulnColumns = defaultConfig().vulnColumns;
        }
        if (actionKeywords == null || actionKeywords.trim().isEmpty()) {
            actionKeywords = defaultConfig().actionKeywords;
        }
        if (heuristicRules == null) {
            heuristicRules = new ArrayList<>();
        }
        if (sensitiveRegex == null) {
            sensitiveRegex = new ArrayList<>();
        }
        if (errorKeywords == null) {
            errorKeywords = new ArrayList<>();
        }
        if (techSignatures == null) {
            techSignatures = new ArrayList<>();
        }
        if (reflectionScan == null) {
            reflectionScan = true;
        }
        if (autoImportSwagger == null) {
            autoImportSwagger = false;
        }
        if (options == null) {
            options = new Options();
        }
        if (uiState == null) {
            uiState = defaultConfig().uiState;
        }
        if (uiState.hiddenColumns == null) {
            uiState.hiddenColumns = new ArrayList<>();
        }
        if (uiState.filters == null) {
            uiState.filters = new UiFilters();
        }
        if (uiState.exportColumns == null) {
            uiState.exportColumns = new ArrayList<>();
        }
        if (uiState.exportPresets == null) {
            uiState.exportPresets = new LinkedHashMap<>();
        }
        if (uiState.columnWidths == null) {
            uiState.columnWidths = new LinkedHashMap<>();
        }
    }

    public static class HeuristicRule {
        public String regex;
        public String hint;

        public HeuristicRule() {
        }

        public HeuristicRule(String regex, String hint) {
            this.regex = regex;
            this.hint = hint;
        }
    }

    public static class TechSignature {
        public String regex;
        public String name;

        public TechSignature() {
        }

        public TechSignature(String regex, String name) {
            this.regex = regex;
            this.name = name;
        }
    }

    public static class Options {
        public boolean onlyInScope = false;
        public boolean enableScannerTraffic = false;
        public boolean enableResponseBodyScan = true;
    }

    public static class UiState {
        public List<String> hiddenColumns = new ArrayList<>();
        public boolean compactView = false;
        public UiFilters filters = new UiFilters();
        public List<String> exportColumns = new ArrayList<>();
        public Map<String, List<String>> exportPresets = new LinkedHashMap<>();
        public Map<String, Integer> columnWidths = new LinkedHashMap<>();
        public int treeDividerLocation = -1;
        public int previewDividerLocation = -1;
        public int verticalDividerLocation = -1;
    }

    public static class UiFilters {
        public String searchText = "";
        public boolean hideDone = false;
        public boolean hideTagged = false;
        public boolean onlyError = false;
        public boolean onlyLeak = false;
        public boolean onlyReflected = false;
        public boolean onlyDiscovered = false;
        public int priorityMode = 0;
        public String pathPrefix = "";
        public boolean searchIncludeRaw = false;
    }
}
