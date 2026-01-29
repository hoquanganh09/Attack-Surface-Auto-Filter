package burp;

public enum Tag {
    OBJECT_ID("ID"),
    ACTION_WRITE("Action"),
    BAD_REST_GET("Bad-GET"),
    TENANT_SCOPE("Tenant"),
    FILE("File"),
    AUTH_FLOW("Auth"),
    NOISE_UI("Noise"),
    STATIC_ASSET("Static"),
    PINNED("Pinned");

    private final String label;

    Tag(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
