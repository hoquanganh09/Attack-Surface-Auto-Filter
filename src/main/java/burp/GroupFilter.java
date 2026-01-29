package burp;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

public final class GroupFilter {
    private GroupFilter() {
    }

    public static List<GroupEntry> apply(List<GroupEntry> input, FilterState filter, List<String> noiseParams) {
        List<GroupEntry> output = new ArrayList<>();
        String text = filter.searchText == null ? "" : filter.searchText.trim().toLowerCase();

        for (GroupEntry entry : input) {
            if (filter.hideTagged && entry.isAnyTagged()) {
                continue;
            }
            if (filter.hideDone && entry.isDone()) {
                continue;
            }
            if (filter.onlyError && !entry.hasError()) {
                continue;
            }
            if (filter.onlyLeak && !entry.hasLeak()) {
                continue;
            }
            if (filter.onlyReflected && !entry.hasReflected()) {
                continue;
            }
            if (filter.onlyDiscovered && !entry.isDiscovered()) {
                continue;
            }
            if (!matchesPriority(entry, filter.priorityMode)) {
                continue;
            }
            if (filter.pathPrefix != null && !filter.pathPrefix.isEmpty()) {
                if (!entry.getFunctionPath().startsWith(filter.pathPrefix)) {
                    continue;
                }
            }
            if (!text.isEmpty() && !matchesSearch(entry, text, noiseParams, filter.searchIncludeRaw)) {
                continue;
            }
            output.add(entry);
        }

        Collections.sort(output, Comparator
                .comparing(GroupEntry::getFunctionPath, String.CASE_INSENSITIVE_ORDER)
                .thenComparing((GroupEntry entry) -> priorityRank(entry.getPriority()), Comparator.reverseOrder())
                .thenComparing(GroupEntry::getMethod, String.CASE_INSENSITIVE_ORDER));
        return output;
    }

    private static boolean matchesSearch(GroupEntry entry,
                                         String text,
                                         List<String> noiseParams,
                                         boolean includeRawUrl) {
        String haystack = entry.getSearchText(noiseParams, includeRawUrl);
        return haystack.contains(text);
    }

    private static boolean matchesPriority(GroupEntry entry, int mode) {
        if (mode <= 0) {
            return true;
        }
        int rank = priorityRank(entry.getPriority());
        switch (mode) {
            case 1:
                return rank == 3;
            case 2:
                return rank >= 2;
            case 3:
                return rank == 1;
            default:
                return true;
        }
    }

    private static int priorityRank(String value) {
        if (value == null) {
            return 0;
        }
        switch (value.toUpperCase()) {
            case "HIGH":
                return 3;
            case "MED":
                return 2;
            default:
                return 1;
        }
    }
}
