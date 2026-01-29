package burp;

import com.fasterxml.jackson.databind.ObjectMapper;

import javax.swing.JFileChooser;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicReference;

public class BurpExtender implements IBurpExtender, IHttpListener, ITab, IContextMenuFactory, IExtensionStateListener,
        AttackSurfaceController {

    private static final String CONFIG_KEY = "asaf.config";
    private static final int MAX_SCAN_BYTES = 10 * 1024;
    private static final int MAX_SWAGGER_BYTES = 200 * 1024;
    private static final int MAX_PREVIEW_BYTES = 50 * 1024;

    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;
    private AttackSurfacePanel panel;
    private final GroupStore store = new GroupStore();
    private final BlockingQueue<HttpEvent> queue = new LinkedBlockingQueue<>(10000);
    private ExecutorService worker;
    private ExecutorService importer;
    private ExecutorService exporter;
    private Debouncer debouncer;
    private final AtomicReference<CompiledConfig> configRef = new AtomicReference<>();
    private Config config;
    private ObjectMapper mapper;
    private volatile boolean paused = false;
    private final Set<String> techStack = new LinkedHashSet<>();
    private final Set<String> swaggerProcessed = new LinkedHashSet<>();

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        this.callbacks = callbacks;
        this.helpers = callbacks.getHelpers();
        this.mapper = new ObjectMapper();
        callbacks.setExtensionName("Attack Surface Auto-Filter");

        loadConfig();
        configRef.set(CompiledConfig.from(config));
        store.setVulnColumns(config.vulnColumns);

        panel = new AttackSurfacePanel(this);
        callbacks.addSuiteTab(this);
        callbacks.registerHttpListener(this);
        callbacks.registerContextMenuFactory(this);
        callbacks.registerExtensionStateListener(this);

        debouncer = new Debouncer(500);
        startWorker();

        callbacks.printOutput("Attack Surface Auto-Filter loaded. "
                + BuildInfo.SIGNATURE + " v" + BuildInfo.VERSION
                + " (" + BuildInfo.BUILD_TIME + ")");
    }

    @Override
    public String getTabCaption() {
        return "Attack Surface";
    }

    @Override
    public Component getUiComponent() {
        return panel;
    }

    @Override
    public void processHttpMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse messageInfo) {
        handleMessage(toolFlag, messageIsRequest, messageInfo);
    }

    @Override
    public List<JMenuItem> createMenuItems(IContextMenuInvocation invocation) {
        IHttpRequestResponse[] messages = invocation.getSelectedMessages();
        if (messages == null || messages.length == 0) {
            return null;
        }
        List<JMenuItem> items = new ArrayList<>();

        JMenuItem sendItem = new JMenuItem("Send to Attack Surface");
        sendItem.addActionListener(e -> {
            int toolFlag = invocation.getToolFlag();
            for (IHttpRequestResponse message : messages) {
                handleMessage(toolFlag, false, message);
            }
        });
        items.add(sendItem);

        JMenu payloadMenu = new JMenu("Generate Payloads");

        JMenuItem idorPayloads = new JMenuItem("IDOR");
        idorPayloads.addActionListener(e -> copyPayloadsFromMessage(messages[0], PayloadType.IDOR));
        payloadMenu.add(idorPayloads);

        JMenuItem xssPayloads = new JMenuItem("XSS");
        xssPayloads.addActionListener(e -> copyPayloadsFromMessage(messages[0], PayloadType.XSS));
        payloadMenu.add(xssPayloads);

        JMenuItem sqliPayloads = new JMenuItem("SQLi");
        sqliPayloads.addActionListener(e -> copyPayloadsFromMessage(messages[0], PayloadType.SQLI));
        payloadMenu.add(sqliPayloads);

        items.add(payloadMenu);

        return items;
    }

    @Override
    public void extensionUnloaded() {
        if (worker != null) {
            worker.shutdownNow();
        }
        if (importer != null) {
            importer.shutdownNow();
        }
        if (exporter != null) {
            exporter.shutdownNow();
        }
        if (debouncer != null) {
            debouncer.shutdown();
        }
    }

    @Override
    public void onExportRequested(List<String> columns) {
        List<GroupEntry> rows = panel.getDisplayedRows();
        SwingUtilities.invokeLater(() -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setSelectedFile(new File("attack-surface-checklist.xlsx"));
            int result = chooser.showSaveDialog(panel);
            if (result != JFileChooser.APPROVE_OPTION) {
                return;
            }
            File file = chooser.getSelectedFile();
            if (!file.getName().toLowerCase().endsWith(".xlsx")) {
                file = new File(file.getParentFile(), file.getName() + ".xlsx");
            }
            if (exporter == null) {
                startExporter();
            }
            File target = file;
            List<GroupEntry> snapshot = new ArrayList<>(rows);
            List<String> selectedColumns = columns == null ? new ArrayList<>() : new ArrayList<>(columns);
            updateStatus("Exporting Excel...");
            exporter.submit(() -> {
                try {
                    ExportService.export(target, snapshot, config.vulnColumns, config.noiseParams, selectedColumns);
                    SwingUtilities.invokeLater(() -> {
                        UiUtils.showMessage(panel, "Exported: " + target.getAbsolutePath());
                        updateStatus("Export complete: " + target.getName());
                    });
                } catch (Exception ex) {
                    SwingUtilities.invokeLater(() -> {
                        UiUtils.showMessage(panel, "Export failed: " + ex.getMessage());
                        updateStatus("Export failed");
                    });
                }
            });
        });
    }

    @Override
    public void onExportSettingsRequested() {
        SwingUtilities.invokeLater(() -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setSelectedFile(new File("attack-surface-settings.json"));
            int result = chooser.showSaveDialog(panel);
            if (result != JFileChooser.APPROVE_OPTION) {
                return;
            }
            File file = chooser.getSelectedFile();
            if (!file.getName().toLowerCase().endsWith(".json")) {
                file = new File(file.getParentFile(), file.getName() + ".json");
            }
            try {
                mapper.writerWithDefaultPrettyPrinter().writeValue(file, config);
                UiUtils.showMessage(panel, "Settings exported: " + file.getAbsolutePath());
            } catch (Exception ex) {
                UiUtils.showMessage(panel, "Settings export failed: " + ex.getMessage());
            }
        });
    }

    @Override
    public void onImportSettingsRequested() {
        SwingUtilities.invokeLater(() -> {
            JFileChooser chooser = new JFileChooser();
            int result = chooser.showOpenDialog(panel);
            if (result != JFileChooser.APPROVE_OPTION) {
                return;
            }
            File file = chooser.getSelectedFile();
            try (FileInputStream in = new FileInputStream(file)) {
                Config newConfig = mapper.readValue(in, Config.class);
                if (newConfig == null) {
                    UiUtils.showMessage(panel, "Invalid settings file.");
                    return;
                }
                newConfig.normalize();
                config = newConfig;
                saveConfig();
                updateCompiledConfig();
                store.setVulnColumns(config.vulnColumns);
                panel.updateConfigView(config);
                refreshPanel();
                UiUtils.showMessage(panel, "Settings imported: " + file.getAbsolutePath());
            } catch (Exception ex) {
                UiUtils.showMessage(panel, "Settings import failed: " + ex.getMessage());
            }
        });
    }

    @Override
    public void onUiStateUpdated(Config.UiState uiState) {
        if (uiState == null) {
            return;
        }
        config.normalize();
        config.uiState = uiState;
        saveConfig();
    }

    @Override
    public void onSaveProjectRequested() {
        List<GroupEntry> rows = store.snapshot();
        SwingUtilities.invokeLater(() -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setSelectedFile(new File("attack-surface.asaf"));
            int result = chooser.showSaveDialog(panel);
            if (result != JFileChooser.APPROVE_OPTION) {
                return;
            }
            File file = chooser.getSelectedFile();
            if (!file.getName().toLowerCase().endsWith(".asaf")) {
                file = new File(file.getParentFile(), file.getName() + ".asaf");
            }
            try (FileOutputStream out = new FileOutputStream(file)) {
                ProjectState state = ProjectState.fromEntries(rows, config);
                mapper.writerWithDefaultPrettyPrinter().writeValue(out, state);
                UiUtils.showMessage(panel, "Project saved: " + file.getAbsolutePath());
            } catch (Exception ex) {
                UiUtils.showMessage(panel, "Save failed: " + ex.getMessage());
            }
        });
    }

    @Override
    public void onLoadProjectRequested() {
        SwingUtilities.invokeLater(() -> {
            JFileChooser chooser = new JFileChooser();
            int result = chooser.showOpenDialog(panel);
            if (result != JFileChooser.APPROVE_OPTION) {
                return;
            }
            File file = chooser.getSelectedFile();
            try (FileInputStream in = new FileInputStream(file)) {
                ProjectState state = mapper.readValue(in, ProjectState.class);
                if (state == null) {
                    UiUtils.showMessage(panel, "Invalid project file.");
                    return;
                }
                List<GroupEntry> entries = state.toEntries();
                store.replaceAll(entries);
                if (state.config != null) {
                    state.config.normalize();
                    config = state.config;
                    saveConfig();
                    updateCompiledConfig();
                    panel.updateConfigView(config);
                }
                store.setVulnColumns(config.vulnColumns);
                techStack.clear();
                swaggerProcessed.clear();
                panel.setTechStack("");
                refreshPanel();
                UiUtils.showMessage(panel, "Project loaded: " + file.getAbsolutePath());
            } catch (Exception ex) {
                UiUtils.showMessage(panel, "Load failed: " + ex.getMessage());
            }
        });
    }

    @Override
    public void onScopeUpdated(boolean onlyInScope, String allowlistCsv) {
        if (config.options == null) {
            config.options = new Config.Options();
        }
        config.options.onlyInScope = onlyInScope;
        config.hostAllowlist = parseAllowlist(allowlistCsv);
        saveConfig();
        updateCompiledConfig();
        panel.updateConfigView(config);
    }

    @Override
    public void onVulnColumnsUpdated(List<String> columns) {
        config.vulnColumns = columns == null ? new ArrayList<>() : new ArrayList<>(columns);
        saveConfig();
        updateCompiledConfig();
        store.setVulnColumns(config.vulnColumns);
        panel.updateConfigView(config);
        refreshPanel();
    }

    @Override
    public void onClearRequested() {
        store.clear();
        refreshPanel();
    }

    @Override
    public void onPauseToggled(boolean paused) {
        this.paused = paused;
    }

    @Override
    public void onEnableScannerTrafficUpdated(boolean enabled) {
        if (config.options == null) {
            config.options = new Config.Options();
        }
        config.options.enableScannerTraffic = enabled;
        saveConfig();
        updateCompiledConfig();
        panel.updateConfigView(config);
    }

    @Override
    public void onImportSitemap(String urlPrefix) {
        if (importer == null) {
            startImporter();
        }
        importer.submit(() -> importSitemap(urlPrefix));
    }

    @Override
    public void onConfigUpdated(Config newConfig) {
        if (newConfig == null) {
            return;
        }
        config = newConfig;
        saveConfig();
        updateCompiledConfig();
        store.setVulnColumns(config.vulnColumns);
        panel.updateConfigView(config);
    }

    @Override
    public void onNoisePathRuleAdded(String pathContains) {
        applyNoiseRule(pathContains, true);
    }

    @Override
    public void onNoiseParamRuleAdded(String paramKey) {
        applyNoiseRule(paramKey, false);
    }

    @Override
    public Config getConfig() {
        return config;
    }

    private void loadConfig() {
        String json = callbacks.loadExtensionSetting(CONFIG_KEY);
        if (json == null || json.trim().isEmpty()) {
            config = Config.defaultConfig();
            saveConfig();
            return;
        }
        try {
            config = mapper.readValue(json, Config.class);
            config.normalize();
        } catch (Exception ex) {
            config = Config.defaultConfig();
            saveConfig();
        }
    }

    private void saveConfig() {
        try {
            String json = mapper.writeValueAsString(config);
            callbacks.saveExtensionSetting(CONFIG_KEY, json);
        } catch (Exception ex) {
            callbacks.printError("Failed to save config: " + ex.getMessage());
        }
    }

    private void updateCompiledConfig() {
        configRef.set(CompiledConfig.from(config));
    }

    private boolean handleMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse messageInfo) {
        if (paused) {
            return false;
        }
        CompiledConfig cfg = configRef.get();
        if (toolFlag == IBurpExtenderCallbacks.TOOL_SCANNER && !cfg.enableScannerTraffic) {
            return false;
        }
        if (messageIsRequest) {
            return false;
        }
        if (messageInfo == null || messageInfo.getRequest() == null) {
            return false;
        }
        IRequestInfo requestInfo = helpers.analyzeRequest(messageInfo);
        URL url = requestInfo.getUrl();
        if (url == null) {
            return false;
        }
        if (cfg.onlyInScope && !callbacks.isInScope(url)) {
            return false;
        }
        if (!hostAllowed(url, cfg)) {
            return false;
        }
        byte[] responseBytes = messageInfo.getResponse();
        if (responseBytes == null) {
            return false;
        }
        IResponseInfo responseInfo = helpers.analyzeResponse(responseBytes);
        HttpEvent event = buildEvent(messageInfo, requestInfo, responseInfo);
        if (event == null) {
            return false;
        }
        updateTechStack(requestInfo.getUrl(), responseInfo);
        maybeDiscoverSwagger(requestInfo.getUrl(), messageInfo.getResponse());
        return queue.offer(event);
    }

    private void copyPayloadsFromMessage(IHttpRequestResponse message, PayloadType type) {
        if (message == null) {
            return;
        }
        IRequestInfo requestInfo = helpers.analyzeRequest(message);
        String exampleUrl = requestInfo.getUrl() == null ? "" : requestInfo.getUrl().toString();
        List<String> keys = extractParamKeys(requestInfo);
        String payloads;
        switch (type) {
            case IDOR:
                payloads = PayloadGenerator.idorPayloads(exampleUrl, keys);
                break;
            case SQLI:
                payloads = PayloadGenerator.sqliPayloads(keys);
                break;
            default:
                payloads = PayloadGenerator.xssPayloads(keys);
                break;
        }
        UiUtils.copyToClipboard(payloads);
    }

    private List<String> extractParamKeys(IRequestInfo requestInfo) {
        List<String> keys = new ArrayList<>();
        if (requestInfo == null) {
            return keys;
        }
        List<IParameter> params = requestInfo.getParameters();
        if (params == null) {
            return keys;
        }
        for (IParameter param : params) {
            if (param == null) {
                continue;
            }
            byte type = param.getType();
            if (type != IParameter.PARAM_URL && type != IParameter.PARAM_BODY) {
                continue;
            }
            String name = param.getName();
            if (name == null || name.isEmpty()) {
                continue;
            }
            if (!keys.contains(name)) {
                keys.add(name);
            }
        }
        return keys;
    }

    private enum PayloadType {
        IDOR,
        XSS,
        SQLI
    }

    private void startWorker() {
        worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "asaf-worker");
            t.setDaemon(true);
            return t;
        });
        worker.submit(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    HttpEvent event = queue.take();
                    CompiledConfig cfg = configRef.get();
                    NormalizedRequest normalized = Normalizer.normalize(event, cfg);
                    if (normalized == null) {
                        continue;
                    }
                    store.upsert(normalized, event);
                    debouncer.call(() -> SwingUtilities.invokeLater(this::refreshPanel));
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (Exception ex) {
                    callbacks.printError("Worker error: " + ex.getMessage());
                }
            }
        });
    }

    private void startImporter() {
        importer = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "asaf-importer");
            t.setDaemon(true);
            return t;
        });
    }

    private void startExporter() {
        exporter = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "asaf-exporter");
            t.setDaemon(true);
            return t;
        });
    }

    private void importSitemap(String urlPrefix) {
        try {
            updateStatus("Importing sitemap...");
            String prefix = urlPrefix == null ? "" : urlPrefix.trim();
            IHttpRequestResponse[] items = callbacks.getSiteMap(prefix.isEmpty() ? null : prefix);
            int total = items == null ? 0 : items.length;
            int queued = 0;
            if (items != null) {
                for (IHttpRequestResponse item : items) {
                    if (handleMessage(IBurpExtenderCallbacks.TOOL_TARGET, false, item)) {
                        queued++;
                    }
                }
            }
            updateStatus("Sitemap import complete: " + queued + "/" + total);
        } catch (Exception ex) {
            updateStatus("Sitemap import failed");
            callbacks.printError("Sitemap import failed: " + ex.getMessage());
        }
    }

    private void refreshPanel() {
        if (panel != null) {
            panel.updateData(store.snapshot());
        }
    }

    private void updateStatus(String text) {
        if (panel != null) {
            panel.setStatus(text);
        }
    }

    private void applyNoiseRule(String value, boolean isPathRule) {
        if (value == null) {
            return;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        config.normalize();
        List<String> target = isPathRule ? config.noisePathContains : config.noiseParams;
        if (target == null) {
            target = new ArrayList<>();
        }
        boolean added = addUniqueIgnoreCase(target, trimmed);
        if (isPathRule) {
            config.noisePathContains = target;
        } else {
            config.noiseParams = target;
        }
        int removed = isPathRule ? store.removeByNoisePath(trimmed) : store.removeByNoiseParam(trimmed);
        if (added) {
            saveConfig();
            updateCompiledConfig();
        }
        if (panel != null) {
            panel.updateConfigView(config);
        }
        if (added || removed > 0) {
            refreshPanel();
        }
        String type = isPathRule ? "path" : "param";
        updateStatus("Noise rule added (" + type + "): " + trimmed + " | removed: " + removed);
    }

    private static boolean addUniqueIgnoreCase(List<String> list, String value) {
        if (list == null) {
            return false;
        }
        String candidate = value == null ? "" : value.trim();
        if (candidate.isEmpty()) {
            return false;
        }
        for (String existing : list) {
            if (existing != null && existing.trim().equalsIgnoreCase(candidate)) {
                return false;
            }
        }
        list.add(candidate);
        return true;
    }

    private void updateTechStack(URL url, IResponseInfo responseInfo) {
        if (url == null || responseInfo == null) {
            return;
        }
        CompiledConfig cfg = configRef.get();
        boolean changed = false;
        String path = url.getPath() == null ? "" : url.getPath().toLowerCase();

        if (path.endsWith(".php")) {
            changed |= techStack.add("PHP");
        } else if (path.endsWith(".jsp")) {
            changed |= techStack.add("Java");
        } else if (path.endsWith(".aspx")) {
            changed |= techStack.add("ASP.NET");
        }

        List<String> headers = responseInfo.getHeaders();
        if (headers != null) {
            for (String header : headers) {
                if (header == null) {
                    continue;
                }
                String lower = header.toLowerCase();
                if (lower.startsWith("server:") || lower.startsWith("x-powered-by:")
                        || lower.startsWith("set-cookie:")) {
                    for (CompiledConfig.TechSignature signature : cfg.techSignatures) {
                        if (signature.pattern.matcher(header).find()) {
                            changed |= techStack.add(signature.name);
                        }
                    }
                }
            }
        }

        if (changed) {
            panel.setTechStack("Tech: " + String.join(", ", techStack));
        }
    }

    private void maybeDiscoverSwagger(URL url, byte[] response) {
        if (url == null || response == null) {
            return;
        }
        String path = url.getPath();
        if (!isSwaggerPath(path)) {
            return;
        }
        String urlKey = url.toString();
        if (swaggerProcessed.contains(urlKey)) {
            return;
        }
        swaggerProcessed.add(urlKey);

        CompiledConfig cfg = configRef.get();
        if (cfg.autoImportSwagger) {
            enqueueSwaggerImport(urlKey, response);
            return;
        }
        AtomicBoolean approved = new AtomicBoolean(false);
        try {
            SwingUtilities.invokeAndWait(() -> {
                int result = JOptionPane.showConfirmDialog(panel,
                        "Swagger/OpenAPI detected. Import endpoints?\n" + urlKey,
                        "Import Swagger",
                        JOptionPane.OK_CANCEL_OPTION);
                approved.set(result == JOptionPane.OK_OPTION);
            });
        } catch (Exception ignored) {
            return;
        }
        if (approved.get()) {
            enqueueSwaggerImport(urlKey, response);
        }
    }

    private void enqueueSwaggerImport(String urlKey, byte[] response) {
        if (importer == null) {
            startImporter();
        }
        byte[] copy = Arrays.copyOf(response, response.length);
        importer.submit(() -> importSwagger(urlKey, copy));
    }

    private void importSwagger(String urlKey, byte[] response) {
        try {
            updateStatus("Parsing Swagger...");
            IResponseInfo responseInfo = helpers.analyzeResponse(response);
            String body = extractResponseBody(response, responseInfo, MAX_SWAGGER_BYTES);
            if (body.isEmpty()) {
                updateStatus("Swagger empty");
                return;
            }
            List<DiscoveredEndpoint> endpoints = SwaggerParser.parse(body);
            int count = 0;
            for (DiscoveredEndpoint ep : endpoints) {
                store.upsertDiscovered(ep.method, ep.path);
                count++;
            }
            updateStatus("Swagger imported: " + count + " endpoints");
            refreshPanel();
        } catch (Exception ex) {
            callbacks.printError("Swagger import failed: " + ex.getMessage());
            updateStatus("Swagger import failed");
        }
    }

    private boolean isSwaggerPath(String path) {
        if (path == null) {
            return false;
        }
        String lower = path.toLowerCase();
        return lower.endsWith("swagger.json")
                || lower.endsWith("openapi.json")
                || lower.endsWith("swagger.yaml")
                || lower.endsWith("swagger.yml")
                || lower.endsWith("openapi.yaml")
                || lower.endsWith("openapi.yml")
                || lower.endsWith("/v2/api-docs")
                || lower.endsWith("/v3/api-docs");
    }

    private HttpEvent buildEvent(IHttpRequestResponse messageInfo, IRequestInfo requestInfo, IResponseInfo responseInfo) {
        if (messageInfo == null || requestInfo == null) {
            return null;
        }
        URL url = requestInfo.getUrl();
        if (url == null) {
            return null;
        }
        byte[] request = messageInfo.getRequest();
        if (request == null) {
            return null;
        }
        byte[] response = messageInfo.getResponse();
        if (response == null) {
            return null;
        }

        String method = requestInfo.getMethod();
        String path = url.getPath();
        String query = url.getQuery();
        String contentType = headerValue(requestInfo.getHeaders(), "content-type");
        String responseContentType = headerValue(responseInfo.getHeaders(), "content-type");
        int statusCode = responseInfo == null ? 0 : responseInfo.getStatusCode();
        int responseSize = response.length;

        String requestStr = helpers.bytesToString(request);
        int bodyOffset = requestInfo.getBodyOffset();
        String body = bodyOffset >= 0 && bodyOffset <= requestStr.length()
                ? requestStr.substring(bodyOffset)
                : "";

        String responseBody = extractResponseBody(response, responseInfo, MAX_SCAN_BYTES);
        String requestRaw = extractRawString(request, MAX_PREVIEW_BYTES);
        String responseRaw = extractRawString(response, MAX_PREVIEW_BYTES);
        String exampleUrl = url.toString();

        return new HttpEvent(System.currentTimeMillis(), method, path, query, body, contentType, responseBody,
                statusCode, responseSize, responseContentType, requestRaw, responseRaw, exampleUrl);
    }

    private String extractResponseBody(byte[] response, IResponseInfo responseInfo, int maxBytes) {
        if (response == null) {
            return "";
        }
        if (responseInfo == null) {
            return "";
        }
        int offset = responseInfo.getBodyOffset();
        if (offset < 0 || offset >= response.length) {
            return "";
        }
        int len = Math.min(maxBytes, response.length - offset);
        if (len <= 0) {
            return "";
        }
        byte[] slice = Arrays.copyOfRange(response, offset, offset + len);
        return helpers.bytesToString(slice);
    }

    private String headerValue(List<String> headers, String headerName) {
        if (headers == null) {
            return null;
        }
        for (String header : headers) {
            int idx = header.indexOf(':');
            if (idx <= 0) {
                continue;
            }
            String name = header.substring(0, idx).trim();
            if (name.equalsIgnoreCase(headerName)) {
                return header.substring(idx + 1).trim();
            }
        }
        return null;
    }

    private String extractRawString(byte[] bytes, int maxBytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        int len = Math.min(maxBytes, bytes.length);
        byte[] slice = Arrays.copyOf(bytes, len);
        return helpers.bytesToString(slice);
    }

    private boolean hostAllowed(URL url, CompiledConfig cfg) {
        if (url == null) {
            return false;
        }
        List<String> allowlist = cfg.hostAllowlistLower;
        if (allowlist == null || allowlist.isEmpty()) {
            return true;
        }
        String host = url.getHost();
        if (host == null) {
            return false;
        }
        String lower = host.toLowerCase();
        for (String allowed : allowlist) {
            if (allowed == null || allowed.isEmpty()) {
                continue;
            }
            if (lower.contains(allowed)) {
                return true;
            }
        }
        return false;
    }

    private List<String> parseAllowlist(String csv) {
        List<String> list = new ArrayList<>();
        if (csv == null || csv.trim().isEmpty()) {
            return list;
        }
        String[] parts = csv.split(",");
        for (String part : parts) {
            String value = part.trim();
            if (!value.isEmpty()) {
                list.add(value);
            }
        }
        return list;
    }
}
