package burp;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

public final class CompiledConfig {
    public final Config config;
    public final Pattern actionKeywordPattern;
    public final Set<String> noiseParamExactLower;
    public final List<String> noisePathContainsLower;
    public final List<String> hostAllowlistLower;
    public final boolean onlyInScope;
    public final boolean enableScannerTraffic;
    public final boolean enableResponseBodyScan;
    public final boolean reflectionScan;
    public final boolean autoImportSwagger;
    public final Pattern staticPathPattern;
    public final List<HeuristicRule> heuristicRules;
    public final List<SensitiveRule> sensitiveRules;
    public final List<Pattern> errorPatterns;
    public final List<TechSignature> techSignatures;

    private CompiledConfig(Config config,
                           Pattern actionKeywordPattern,
                           Set<String> noiseParamExactLower,
                           List<String> noisePathContainsLower,
                           List<String> hostAllowlistLower,
                           boolean onlyInScope,
                           boolean enableScannerTraffic,
                           boolean enableResponseBodyScan,
                           boolean reflectionScan,
                           boolean autoImportSwagger,
                           Pattern staticPathPattern,
                           List<HeuristicRule> heuristicRules,
                           List<SensitiveRule> sensitiveRules,
                           List<Pattern> errorPatterns,
                           List<TechSignature> techSignatures) {
        this.config = config;
        this.actionKeywordPattern = actionKeywordPattern;
        this.noiseParamExactLower = noiseParamExactLower;
        this.noisePathContainsLower = noisePathContainsLower;
        this.hostAllowlistLower = hostAllowlistLower;
        this.onlyInScope = onlyInScope;
        this.enableScannerTraffic = enableScannerTraffic;
        this.enableResponseBodyScan = enableResponseBodyScan;
        this.reflectionScan = reflectionScan;
        this.autoImportSwagger = autoImportSwagger;
        this.staticPathPattern = staticPathPattern;
        this.heuristicRules = heuristicRules;
        this.sensitiveRules = sensitiveRules;
        this.errorPatterns = errorPatterns;
        this.techSignatures = techSignatures;
    }

    public static CompiledConfig from(Config config) {
        Config base = Config.defaultConfig();
        config.normalize();

        Pattern actionPattern = compilePattern(config.actionKeywords, base.actionKeywords, 0);
        Set<String> noise = new HashSet<>();
        List<String> noiseSrc = config.noiseParams.isEmpty() ? base.noiseParams : config.noiseParams;
        for (String key : noiseSrc) {
            if (key != null) {
                noise.add(key.trim().toLowerCase());
            }
        }

        List<String> noisePathContains = compileLowerList(config.noisePathContains, base.noisePathContains);
        List<String> hostAllowlist = compileLowerList(config.hostAllowlist, base.hostAllowlist);

        Pattern staticPattern = Pattern.compile("(?i).*(\\.js|\\.css|\\.png|\\.jpg|\\.jpeg|\\.gif|\\.svg|\\.woff|\\.woff2|\\.eot|\\.ico|\\.map)(\\?.*)?$");

        List<HeuristicRule> compiledHeuristics = compileHeuristics(config, base);
        List<SensitiveRule> compiledSensitive = compileSensitive(config, base);
        List<Pattern> compiledErrors = compileErrors(config, base);
        List<TechSignature> compiledTech = compileTech(config, base);

        boolean reflectionScan = config.reflectionScan != null ? config.reflectionScan : base.reflectionScan;
        boolean autoImportSwagger = config.autoImportSwagger != null ? config.autoImportSwagger : base.autoImportSwagger;

        return new CompiledConfig(
                config,
                actionPattern,
                Collections.unmodifiableSet(noise),
                Collections.unmodifiableList(noisePathContains),
                Collections.unmodifiableList(hostAllowlist),
                config.options.onlyInScope,
                config.options.enableScannerTraffic,
                config.options.enableResponseBodyScan,
                reflectionScan,
                autoImportSwagger,
                staticPattern,
                Collections.unmodifiableList(compiledHeuristics),
                Collections.unmodifiableList(compiledSensitive),
                Collections.unmodifiableList(compiledErrors),
                Collections.unmodifiableList(compiledTech)
        );
    }

    private static List<HeuristicRule> compileHeuristics(Config config, Config base) {
        List<Config.HeuristicRule> rules = config.heuristicRules.isEmpty() ? base.heuristicRules : config.heuristicRules;
        List<HeuristicRule> compiled = new ArrayList<>();
        for (Config.HeuristicRule rule : rules) {
            if (rule == null || rule.regex == null || rule.regex.trim().isEmpty()) {
                continue;
            }
            Pattern pattern = tryCompile(rule.regex, Pattern.CASE_INSENSITIVE);
            if (pattern != null) {
                String hint = rule.hint == null || rule.hint.trim().isEmpty() ? "?Hint" : rule.hint.trim();
                compiled.add(new HeuristicRule(pattern, hint));
            }
        }
        return compiled;
    }

    private static List<SensitiveRule> compileSensitive(Config config, Config base) {
        List<String> rules = config.sensitiveRegex.isEmpty() ? base.sensitiveRegex : config.sensitiveRegex;
        List<SensitiveRule> compiled = new ArrayList<>();
        for (int i = 0; i < rules.size(); i++) {
            String raw = rules.get(i);
            if (raw == null || raw.trim().isEmpty()) {
                continue;
            }
            String label = labelForIndex(i);
            String regex = raw.trim();
            int sep = raw.indexOf("::");
            if (sep > 0) {
                label = raw.substring(0, sep).trim();
                regex = raw.substring(sep + 2).trim();
            }
            Pattern pattern = tryCompile(regex, 0);
            if (pattern != null) {
                compiled.add(new SensitiveRule(pattern, label));
            }
        }
        return compiled;
    }

    private static List<Pattern> compileErrors(Config config, Config base) {
        List<String> rules = config.errorKeywords.isEmpty() ? base.errorKeywords : config.errorKeywords;
        List<Pattern> compiled = new ArrayList<>();
        for (String raw : rules) {
            if (raw == null || raw.trim().isEmpty()) {
                continue;
            }
            Pattern pattern = tryCompile(raw.trim(), Pattern.CASE_INSENSITIVE);
            if (pattern != null) {
                compiled.add(pattern);
            }
        }
        return compiled;
    }

    private static List<TechSignature> compileTech(Config config, Config base) {
        List<Config.TechSignature> rules = config.techSignatures.isEmpty() ? base.techSignatures : config.techSignatures;
        List<TechSignature> compiled = new ArrayList<>();
        for (Config.TechSignature rule : rules) {
            if (rule == null || rule.regex == null || rule.regex.trim().isEmpty()) {
                continue;
            }
            Pattern pattern = tryCompile(rule.regex.trim(), Pattern.CASE_INSENSITIVE);
            if (pattern != null) {
                String name = rule.name == null || rule.name.trim().isEmpty() ? "Tech" : rule.name.trim();
                compiled.add(new TechSignature(pattern, name));
            }
        }
        return compiled;
    }

    private static String labelForIndex(int index) {
        switch (index) {
            case 0:
                return "Email";
            case 1:
                return "PrivateKey";
            case 2:
                return "CloudKey";
            case 3:
                return "CloudKey";
            case 4:
                return "Password";
            default:
                return "Sensitive";
        }
    }

    private static Pattern compilePattern(String regex, String fallback, int flags) {
        Pattern compiled = tryCompile(regex, flags);
        if (compiled != null) {
            return compiled;
        }
        Pattern fallbackPattern = tryCompile(fallback, flags);
        if (fallbackPattern != null) {
            return fallbackPattern;
        }
        return Pattern.compile(".*");
    }

    private static Pattern tryCompile(String regex, int flags) {
        if (regex == null || regex.trim().isEmpty()) {
            return null;
        }
        try {
            return Pattern.compile(regex, flags);
        } catch (PatternSyntaxException ex) {
            return null;
        }
    }

    private static List<String> compileLowerList(List<String> primary, List<String> fallback) {
        List<String> source = (primary == null || primary.isEmpty()) ? fallback : primary;
        List<String> output = new ArrayList<>();
        if (source == null) {
            return output;
        }
        for (String item : source) {
            if (item == null) {
                continue;
            }
            String trimmed = item.trim();
            if (!trimmed.isEmpty()) {
                output.add(trimmed.toLowerCase());
            }
        }
        return output;
    }

    public static final class HeuristicRule {
        public final Pattern pattern;
        public final String hint;

        public HeuristicRule(Pattern pattern, String hint) {
            this.pattern = pattern;
            this.hint = hint;
        }
    }

    public static final class SensitiveRule {
        public final Pattern pattern;
        public final String label;

        public SensitiveRule(Pattern pattern, String label) {
            this.pattern = pattern;
            this.label = label;
        }
    }

    public static final class TechSignature {
        public final Pattern pattern;
        public final String name;

        public TechSignature(Pattern pattern, String name) {
            this.pattern = pattern;
            this.name = name;
        }
    }
}
