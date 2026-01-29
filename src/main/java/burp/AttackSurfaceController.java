package burp;

public interface AttackSurfaceController {
    void onExportRequested(java.util.List<String> columns);
    void onExportSettingsRequested();
    void onImportSettingsRequested();
    void onSaveProjectRequested();
    void onLoadProjectRequested();
    void onUiStateUpdated(Config.UiState uiState);
    void onScopeUpdated(boolean onlyInScope, String allowlistCsv);
    void onVulnColumnsUpdated(java.util.List<String> columns);
    void onClearRequested();
    void onPauseToggled(boolean paused);
    void onEnableScannerTrafficUpdated(boolean enabled);
    void onImportSitemap(String urlPrefix);
    void onConfigUpdated(Config config);
    void onNoisePathRuleAdded(String pathContains);
    void onNoiseParamRuleAdded(String paramKey);
    Config getConfig();
}
