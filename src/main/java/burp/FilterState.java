package burp;

public class FilterState {
    public String searchText = "";
    public boolean hideTagged = false;
    public boolean hideDone = false;
    public boolean onlyError = false;
    public boolean onlyLeak = false;
    public boolean onlyReflected = false;
    public boolean onlyDiscovered = false;
    public int priorityMode = 0;
    public String pathPrefix = "";
    public boolean searchIncludeRaw = false;
}
