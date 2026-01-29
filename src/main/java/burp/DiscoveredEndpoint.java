package burp;

public final class DiscoveredEndpoint {
    public final String method;
    public final String path;

    public DiscoveredEndpoint(String method, String path) {
        this.method = method;
        this.path = path;
    }
}
