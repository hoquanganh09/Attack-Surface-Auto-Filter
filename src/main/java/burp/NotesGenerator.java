package burp;

import java.util.EnumSet;

public final class NotesGenerator {
    private NotesGenerator() {
    }

    public static String fromTags(EnumSet<Tag> tags) {
        if (tags.contains(Tag.TENANT_SCOPE) && tags.contains(Tag.OBJECT_ID)) {
            return "Check tenant isolation / IDOR";
        }
        if (tags.contains(Tag.FILE)) {
            return "File upload/download surface";
        }
        if (tags.contains(Tag.AUTH_FLOW)) {
            return "Auth flow";
        }
        if (tags.contains(Tag.ACTION_WRITE)) {
            return "Mutating endpoint";
        }
        return "";
    }
}
