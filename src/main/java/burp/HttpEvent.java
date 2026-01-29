package burp;

public final class HttpEvent {
    private final long timestamp;
    private final String method;
    private final String path;
    private final String query;
    private final String body;
    private final String requestContentType;
    private final String responseBody;
    private final int responseStatusCode;
    private final int responseSizeBytes;
    private final String responseContentType;
    private final String requestRaw;
    private final String responseRaw;
    private final String exampleUrl;

    public HttpEvent(long timestamp,
                     String method,
                     String path,
                     String query,
                     String body,
                     String requestContentType,
                     String responseBody,
                     int responseStatusCode,
                     int responseSizeBytes,
                     String responseContentType,
                     String requestRaw,
                     String responseRaw,
                     String exampleUrl) {
        this.timestamp = timestamp;
        this.method = method;
        this.path = path;
        this.query = query;
        this.body = body;
        this.requestContentType = requestContentType;
        this.responseBody = responseBody;
        this.responseStatusCode = responseStatusCode;
        this.responseSizeBytes = responseSizeBytes;
        this.responseContentType = responseContentType;
        this.requestRaw = requestRaw;
        this.responseRaw = responseRaw;
        this.exampleUrl = exampleUrl;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getMethod() {
        return method;
    }

    public String getPath() {
        return path;
    }

    public String getQuery() {
        return query;
    }

    public String getBody() {
        return body;
    }

    public String getRequestContentType() {
        return requestContentType;
    }

    public String getResponseBody() {
        return responseBody;
    }

    public int getResponseStatusCode() {
        return responseStatusCode;
    }

    public int getResponseSizeBytes() {
        return responseSizeBytes;
    }

    public String getResponseContentType() {
        return responseContentType;
    }

    public String getRequestRaw() {
        return requestRaw;
    }

    public String getResponseRaw() {
        return responseRaw;
    }

    public String getExampleUrl() {
        return exampleUrl;
    }
}
