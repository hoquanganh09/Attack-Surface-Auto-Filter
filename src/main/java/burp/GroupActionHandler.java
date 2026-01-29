package burp;

public interface GroupActionHandler {
    void onExcludeSignature(String signature);
    void onExcludePathPrefix(String prefix);
    void onPinSignature(String signature);
}
