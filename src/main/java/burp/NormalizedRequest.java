package burp;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class NormalizedRequest {
    private final String signature;
    private final String method;
    private final String normalizedPath;
    private final String functionPath;
    private final List<String> paramKeysSorted;
    private final List<String> hints;
    private final List<String> reasons;
    private final String priority;
    private final String leakNote;
    private final String errorNote;

    public NormalizedRequest(String signature,
                             String method,
                             String normalizedPath,
                             String functionPath,
                             List<String> paramKeysSorted,
                             List<String> hints,
                             List<String> reasons,
                             String priority,
                             String leakNote,
                             String errorNote) {
        this.signature = signature;
        this.method = method;
        this.normalizedPath = normalizedPath;
        this.functionPath = functionPath;
        this.paramKeysSorted = paramKeysSorted;
        this.hints = hints == null ? Collections.<String>emptyList() : new ArrayList<>(hints);
        this.reasons = reasons == null ? Collections.<String>emptyList() : new ArrayList<>(reasons);
        this.priority = priority == null ? "LOW" : priority;
        this.leakNote = leakNote;
        this.errorNote = errorNote;
    }

    public String getSignature() {
        return signature;
    }

    public String getMethod() {
        return method;
    }

    public String getNormalizedPath() {
        return normalizedPath;
    }

    public String getFunctionPath() {
        return functionPath;
    }

    public List<String> getParamKeysSorted() {
        return new ArrayList<>(paramKeysSorted);
    }

    public List<String> getHints() {
        return new ArrayList<>(hints);
    }

    public List<String> getReasons() {
        return new ArrayList<>(reasons);
    }

    public String getPriority() {
        return priority;
    }

    public String getLeakNote() {
        return leakNote;
    }

    public String getErrorNote() {
        return errorNote;
    }
}
