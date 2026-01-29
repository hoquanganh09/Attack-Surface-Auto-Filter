package burp;

public enum Bucket {
    HIGH,
    MED,
    LOW;

    public static Bucket fromScore(int score) {
        if (score >= 7) {
            return HIGH;
        }
        if (score >= 4) {
            return MED;
        }
        return LOW;
    }
}
