package burp;

import com.fasterxml.jackson.databind.ObjectMapper;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JTree;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.TreeSelectionEvent;
import javax.swing.event.TreeSelectionListener;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import javax.swing.tree.TreeNode;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class AttackSurfacePanel extends JPanel {
    private final AttackSurfaceController controller;
    private final FilterState filterState = new FilterState();
    private final GroupTablePanel tablePanel;
    private final ConfigPanel configPanel;
    private final JCheckBox monitorScannerCheck;
    private final JCheckBox onlyInScopeCheck;
    private final JTextField allowlistField;
    private final JTextField searchField;
    private final JCheckBox onlyUntestedCheck;
    private final JCheckBox hideTaggedCheck;
    private final JCheckBox onlyErrorCheck;
    private final JCheckBox onlyLeakCheck;
    private final JCheckBox onlyReflectedCheck;
    private final JCheckBox onlyDiscoveredCheck;
    private final JCheckBox searchRawCheck;
    private final JComboBox<String> priorityCombo;
    private final JCheckBox compactViewCheck;
    private JToggleButton hideDoneToggle;
    private JToggleButton hideTaggedToggle;
    private final JButton pauseButton;
    private final JLabel statusLabel;
    private final JLabel techLabel;
    private final JLabel statsLabel;
    private final JTree functionTree;
    private final JTextArea requestArea;
    private final JTextArea responseArea;
    private JSplitPane treeSplit;
    private JSplitPane previewSplit;
    private JSplitPane verticalSplit;
    private DefaultTreeModel treeModel;
    private String selectedPath = "";

    private List<GroupEntry> cachedGroups = new ArrayList<>();
    private List<GroupEntry> currentRows = new ArrayList<>();
    private boolean paused = false;
    private boolean suppressScopeUpdate = false;
    private boolean suppressFilterUpdate = false;
    private boolean suppressUiStateUpdate = false;
    private final Debouncer allowlistDebouncer = new Debouncer(600);
    private final Debouncer filterDebouncer = new Debouncer(250);
    private final Debouncer uiStateDebouncer = new Debouncer(600);
    private final JPopupMenu filterPopup;
    private Config config;
    private List<String> lastExportColumns = new ArrayList<>();

    public AttackSurfacePanel(AttackSurfaceController controller) {
        super(new BorderLayout());
        this.controller = controller;

        Config config = controller.getConfig();
        this.config = config;

        JPanel toolbar = new JPanel();
        toolbar.setLayout(new BoxLayout(toolbar, BoxLayout.Y_AXIS));
        toolbar.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));

        JPanel row1 = new JPanel();
        row1.setLayout(new BoxLayout(row1, BoxLayout.X_AXIS));

        JPanel dataPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        dataPanel.setBorder(BorderFactory.createTitledBorder("Data"));

        JButton importSitemap = new JButton("Import Sitemap");
        importSitemap.addActionListener(e -> requestImportSitemap());
        dataPanel.add(importSitemap);

        JButton exportButton = new JButton("Export Excel");
        exportButton.addActionListener(e -> {
            List<String> columns = showExportColumnsDialog();
            if (columns != null) {
                controller.onExportRequested(columns);
            }
        });
        dataPanel.add(exportButton);

        JButton saveProject = new JButton("Save Project");
        saveProject.addActionListener(e -> controller.onSaveProjectRequested());
        dataPanel.add(saveProject);

        JButton loadProject = new JButton("Load Project");
        loadProject.addActionListener(e -> controller.onLoadProjectRequested());
        dataPanel.add(loadProject);

        JPanel scopePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        scopePanel.setBorder(BorderFactory.createTitledBorder("Scope"));

        monitorScannerCheck = new JCheckBox("Monitor Scanner", config.options != null && config.options.enableScannerTraffic);
        monitorScannerCheck.addActionListener(e -> controller.onEnableScannerTrafficUpdated(monitorScannerCheck.isSelected()));
        scopePanel.add(monitorScannerCheck);

        onlyInScopeCheck = new JCheckBox("Only in-scope", config.options != null && config.options.onlyInScope);
        scopePanel.add(onlyInScopeCheck);

        scopePanel.add(new JLabel("Allowlist:"));
        allowlistField = new JTextField(18);
        scopePanel.add(allowlistField);

        JButton applyScope = new JButton("Apply");
        applyScope.addActionListener(e -> applyScopeNow());
        scopePanel.add(applyScope);

        JPanel opsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        opsPanel.setBorder(BorderFactory.createTitledBorder("Ops"));

        JButton exportSettings = new JButton("Export Settings");
        exportSettings.addActionListener(e -> controller.onExportSettingsRequested());
        opsPanel.add(exportSettings);

        JButton importSettings = new JButton("Import Settings");
        importSettings.addActionListener(e -> controller.onImportSettingsRequested());
        opsPanel.add(importSettings);

        JButton clearButton = new JButton("Clear");
        clearButton.addActionListener(e -> controller.onClearRequested());
        opsPanel.add(clearButton);

        pauseButton = new JButton("Pause");
        pauseButton.addActionListener(e -> togglePause());
        opsPanel.add(pauseButton);

        row1.add(dataPanel);
        row1.add(Box.createHorizontalStrut(8));
        row1.add(scopePanel);
        row1.add(Box.createHorizontalGlue());
        row1.add(opsPanel);

        suppressScopeUpdate = true;
        allowlistField.setText(joinAllowlist(config.hostAllowlist));
        suppressScopeUpdate = false;

        onlyInScopeCheck.addActionListener(e -> scheduleScopeUpdate());
        allowlistField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) { scheduleScopeUpdate(); }
            @Override
            public void removeUpdate(DocumentEvent e) { scheduleScopeUpdate(); }
            @Override
            public void changedUpdate(DocumentEvent e) { scheduleScopeUpdate(); }
        });
        allowlistField.addActionListener(e -> applyScopeNow());

        JPanel row2 = new JPanel();
        row2.setLayout(new BoxLayout(row2, BoxLayout.X_AXIS));

        JPanel filterPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        filterPanel.setBorder(BorderFactory.createTitledBorder("Filters"));

        filterPanel.add(new JLabel("Search:"));
        searchField = new JTextField(24);
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) { updateSearch(); }
            @Override
            public void removeUpdate(DocumentEvent e) { updateSearch(); }
            @Override
            public void changedUpdate(DocumentEvent e) { updateSearch(); }
        });
        filterPanel.add(searchField);

        searchRawCheck = new JCheckBox("Raw URL");
        searchRawCheck.addActionListener(e -> {
            if (suppressFilterUpdate) {
                return;
            }
            filterState.searchIncludeRaw = searchRawCheck.isSelected();
            scheduleFilterApply();
            scheduleUiStateSave();
        });
        filterPanel.add(searchRawCheck);

        hideDoneToggle = new JToggleButton("Hide Done");
        hideDoneToggle.addActionListener(e -> {
            if (suppressFilterUpdate) {
                return;
            }
            setHideDone(hideDoneToggle.isSelected());
        });
        filterPanel.add(hideDoneToggle);

        hideTaggedToggle = new JToggleButton("Hide Tagged");
        hideTaggedToggle.addActionListener(e -> {
            if (suppressFilterUpdate) {
                return;
            }
            setHideTagged(hideTaggedToggle.isSelected());
        });
        filterPanel.add(hideTaggedToggle);

        JButton resetQuick = new JButton("Reset Filters");
        resetQuick.addActionListener(e -> resetFilters());
        filterPanel.add(resetQuick);

        onlyUntestedCheck = new JCheckBox("Only Untested");
        onlyUntestedCheck.addActionListener(e -> {
            if (suppressFilterUpdate) {
                return;
            }
            setHideDone(onlyUntestedCheck.isSelected());
        });

        hideTaggedCheck = new JCheckBox("Hide Tagged");
        hideTaggedCheck.addActionListener(e -> {
            if (suppressFilterUpdate) {
                return;
            }
            setHideTagged(hideTaggedCheck.isSelected());
        });

        onlyErrorCheck = new JCheckBox("Has Error");
        onlyErrorCheck.addActionListener(e -> {
            filterState.onlyError = onlyErrorCheck.isSelected();
            scheduleFilterApply();
            scheduleUiStateSave();
        });

        onlyLeakCheck = new JCheckBox("Has Leak");
        onlyLeakCheck.addActionListener(e -> {
            filterState.onlyLeak = onlyLeakCheck.isSelected();
            scheduleFilterApply();
            scheduleUiStateSave();
        });

        onlyReflectedCheck = new JCheckBox("Reflected");
        onlyReflectedCheck.addActionListener(e -> {
            filterState.onlyReflected = onlyReflectedCheck.isSelected();
            scheduleFilterApply();
            scheduleUiStateSave();
        });

        onlyDiscoveredCheck = new JCheckBox("Discovered");
        onlyDiscoveredCheck.addActionListener(e -> {
            filterState.onlyDiscovered = onlyDiscoveredCheck.isSelected();
            scheduleFilterApply();
            scheduleUiStateSave();
        });

        priorityCombo = new JComboBox<>(new String[] { "All", "High", "Med+", "Low" });
        priorityCombo.addActionListener(e -> {
            filterState.priorityMode = priorityCombo.getSelectedIndex();
            scheduleFilterApply();
            scheduleUiStateSave();
        });

        compactViewCheck = new JCheckBox("Compact View");

        filterPopup = buildFilterPopup();
        JButton filterButton = new JButton("Filters");
        filterButton.addActionListener(e -> filterPopup.show(filterButton, 0, filterButton.getHeight()));
        filterPanel.add(filterButton);

        JButton columnsButton = new JButton("Columns");
        columnsButton.addActionListener(e -> showColumnSettings());
        filterPanel.add(columnsButton);

        JButton vulnColumnsButton = new JButton("Vuln Columns");
        vulnColumnsButton.addActionListener(e -> showVulnColumnsDialog());
        filterPanel.add(vulnColumnsButton);

        JPanel statusPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        statusPanel.setBorder(BorderFactory.createTitledBorder("Status"));

        statusLabel = new JLabel("Ready");
        statusPanel.add(statusLabel);

        techLabel = new JLabel("");
        statusPanel.add(techLabel);

        statsLabel = new JLabel("");
        statusPanel.add(statsLabel);

        row2.add(filterPanel);
        row2.add(Box.createHorizontalGlue());
        row2.add(statusPanel);

        toolbar.add(row1);
        toolbar.add(Box.createVerticalStrut(4));
        toolbar.add(row2);
        add(toolbar, BorderLayout.NORTH);

        tablePanel = new GroupTablePanel();
        tablePanel.setOnRowsUpdated(this::applyFilters);
        tablePanel.setVulnColumns(config.vulnColumns);
        tablePanel.setNoiseParams(config.noiseParams);
        compactViewCheck.addActionListener(e -> {
            tablePanel.setCompactView(compactViewCheck.isSelected());
            scheduleUiStateSave();
        });
        tablePanel.setOnSelectionChanged(this::showSample);
        tablePanel.setNoiseRuleListener(new GroupTablePanel.NoiseRuleListener() {
            @Override
            public void onNoisePath(String pathContains) {
                controller.onNoisePathRuleAdded(pathContains);
            }

            @Override
            public void onNoiseParam(String paramKey) {
                controller.onNoiseParamRuleAdded(paramKey);
            }
        });
        tablePanel.setColumnVisibilityListener(this::scheduleUiStateSave);

        functionTree = new JTree();
        functionTree.setRootVisible(true);
        functionTree.addTreeSelectionListener(new TreeSelectionListener() {
            @Override
            public void valueChanged(TreeSelectionEvent e) {
                Object node = e.getPath().getLastPathComponent();
                if (node instanceof DefaultMutableTreeNode) {
                    Object userObject = ((DefaultMutableTreeNode) node).getUserObject();
                    if (userObject instanceof TreeNodeData) {
                        TreeNodeData data = (TreeNodeData) userObject;
                        selectedPath = data.fullPath;
                        filterState.pathPrefix = selectedPath;
                        scheduleUiStateSave();
                        scheduleFilterApply();
                    }
                }
            }
        });

        JPopupMenu treeMenu = new JPopupMenu();
        JMenuItem expandAll = new JMenuItem("Expand all");
        expandAll.addActionListener(e -> expandAll(functionTree, true));
        JMenuItem collapseAll = new JMenuItem("Collapse all");
        collapseAll.addActionListener(e -> expandAll(functionTree, false));
        JMenuItem copyPath = new JMenuItem("Copy function path");
        copyPath.addActionListener(e -> copySelectedTreePath());
        treeMenu.add(expandAll);
        treeMenu.add(collapseAll);
        treeMenu.add(copyPath);

        functionTree.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mousePressed(java.awt.event.MouseEvent e) {
                maybeShowPopup(e);
            }

            @Override
            public void mouseReleased(java.awt.event.MouseEvent e) {
                maybeShowPopup(e);
            }

            private void maybeShowPopup(java.awt.event.MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                int row = functionTree.getRowForLocation(e.getX(), e.getY());
                if (row >= 0) {
                    functionTree.setSelectionRow(row);
                }
                treeMenu.show(functionTree, e.getX(), e.getY());
            }
        });

        treeSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                new JScrollPane(functionTree), tablePanel);
        treeSplit.setDividerLocation(200);
        treeSplit.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY, e -> scheduleUiStateSave());

        JPanel requestPanel = new JPanel(new BorderLayout());
        requestPanel.setBorder(BorderFactory.createTitledBorder("Request (first sample)"));
        requestArea = new JTextArea();
        requestArea.setEditable(false);
        requestArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        requestPanel.add(new JScrollPane(requestArea), BorderLayout.CENTER);

        JPanel responsePanel = new JPanel(new BorderLayout());
        responsePanel.setBorder(BorderFactory.createTitledBorder("Response (first sample)"));
        responseArea = new JTextArea();
        responseArea.setEditable(false);
        responseArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        responsePanel.add(new JScrollPane(responseArea), BorderLayout.CENTER);

        previewSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, requestPanel, responsePanel);
        previewSplit.setResizeWeight(0.5);
        previewSplit.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY, e -> scheduleUiStateSave());

        verticalSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, treeSplit, previewSplit);
        verticalSplit.setResizeWeight(0.7);
        verticalSplit.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY, e -> scheduleUiStateSave());

        ObjectMapper mapper = new ObjectMapper();
        configPanel = new ConfigPanel(mapper, controller);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Checklist", verticalSplit);
        tabs.addTab("Config", configPanel);

        add(tabs, BorderLayout.CENTER);

        applyUiState(config.uiState);
    }

    public void updateData(List<GroupEntry> groups) {
        this.cachedGroups = groups == null ? new ArrayList<>() : new ArrayList<>(groups);
        rebuildTree();
        applyFilters();
    }

    public void updateConfigView(Config config) {
        this.config = config;
        if (config.options != null) {
            monitorScannerCheck.setSelected(config.options.enableScannerTraffic);
            onlyInScopeCheck.setSelected(config.options.onlyInScope);
        }
        suppressScopeUpdate = true;
        allowlistField.setText(joinAllowlist(config.hostAllowlist));
        suppressScopeUpdate = false;
        tablePanel.setVulnColumns(config.vulnColumns);
        tablePanel.setNoiseParams(config.noiseParams);
        configPanel.loadConfig(config);
        applyUiState(config.uiState);
    }

    private void updateSearch() {
        filterState.searchText = searchField.getText();
        scheduleFilterApply();
        scheduleUiStateSave();
    }

    private void applyFilters() {
        List<String> noiseParams = config == null ? null : config.noiseParams;
        List<GroupEntry> filtered = GroupFilter.apply(cachedGroups, filterState, noiseParams);
        currentRows = new ArrayList<>(filtered);
        tablePanel.setRows(filtered);
        updateStats(filtered);
    }

    private void scheduleFilterApply() {
        filterDebouncer.call(() -> SwingUtilities.invokeLater(this::applyFilters));
    }

    private void updateStats(List<GroupEntry> filtered) {
        int total = filtered.size();
        int done = 0;
        int tagged = 0;
        for (GroupEntry entry : filtered) {
            if (entry.isDone()) {
                done++;
            }
            if (entry.isAnyTagged()) {
                tagged++;
            }
        }
        int left = Math.max(0, total - done);
        statsLabel.setText("Left: " + left + " | Tagged: " + tagged + " | Total: " + total);
    }

    private void setHideDone(boolean value) {
        if (suppressFilterUpdate) {
            return;
        }
        suppressFilterUpdate = true;
        try {
            filterState.hideDone = value;
            onlyUntestedCheck.setSelected(value);
            if (hideDoneToggle != null) {
                hideDoneToggle.setSelected(value);
            }
        } finally {
            suppressFilterUpdate = false;
        }
        scheduleFilterApply();
        scheduleUiStateSave();
    }

    private void setHideTagged(boolean value) {
        if (suppressFilterUpdate) {
            return;
        }
        suppressFilterUpdate = true;
        try {
            filterState.hideTagged = value;
            hideTaggedCheck.setSelected(value);
            if (hideTaggedToggle != null) {
                hideTaggedToggle.setSelected(value);
            }
        } finally {
            suppressFilterUpdate = false;
        }
        scheduleFilterApply();
        scheduleUiStateSave();
    }

    private void scheduleUiStateSave() {
        if (suppressUiStateUpdate) {
            return;
        }
        uiStateDebouncer.call(() -> SwingUtilities.invokeLater(this::persistUiState));
    }

    private void persistUiState() {
        if (suppressUiStateUpdate) {
            return;
        }
        Config cfg = controller.getConfig();
        if (cfg == null) {
            return;
        }
        cfg.normalize();
        Config.UiState state = cfg.uiState == null ? new Config.UiState() : cfg.uiState;
        state.hiddenColumns = tablePanel.getHiddenColumnNames();
        state.compactView = tablePanel.isCompactView();
        state.columnWidths = tablePanel.getColumnWidths();
        if (treeSplit != null) {
            state.treeDividerLocation = treeSplit.getDividerLocation();
        }
        if (previewSplit != null) {
            state.previewDividerLocation = previewSplit.getDividerLocation();
        }
        if (verticalSplit != null) {
            state.verticalDividerLocation = verticalSplit.getDividerLocation();
        }

        Config.UiFilters filters = state.filters == null ? new Config.UiFilters() : state.filters;
        filters.searchText = filterState.searchText == null ? "" : filterState.searchText;
        filters.hideDone = filterState.hideDone;
        filters.hideTagged = filterState.hideTagged;
        filters.onlyError = filterState.onlyError;
        filters.onlyLeak = filterState.onlyLeak;
        filters.onlyReflected = filterState.onlyReflected;
        filters.onlyDiscovered = filterState.onlyDiscovered;
        filters.priorityMode = filterState.priorityMode;
        filters.pathPrefix = filterState.pathPrefix == null ? "" : filterState.pathPrefix;
        filters.searchIncludeRaw = filterState.searchIncludeRaw;
        state.filters = filters;

        state.exportColumns = new ArrayList<>(lastExportColumns);
        cfg.uiState = state;
        controller.onUiStateUpdated(state);
    }

    private void persistExportPresets(Map<String, List<String>> presets) {
        if (config == null) {
            return;
        }
        config.normalize();
        Config.UiState state = config.uiState == null ? new Config.UiState() : config.uiState;
        state.exportPresets = new java.util.LinkedHashMap<>();
        if (presets != null) {
            state.exportPresets.putAll(presets);
        }
        config.uiState = state;
        controller.onUiStateUpdated(state);
    }

    private void applyUiState(Config.UiState uiState) {
        if (uiState == null) {
            return;
        }
        suppressUiStateUpdate = true;
        suppressFilterUpdate = true;
        try {
            if (uiState.hiddenColumns != null) {
                tablePanel.setHiddenColumns(uiState.hiddenColumns);
            }
            if (uiState.columnWidths != null) {
                tablePanel.setColumnWidths(uiState.columnWidths);
            }
            compactViewCheck.setSelected(uiState.compactView);
            tablePanel.setCompactView(uiState.compactView);

            Config.UiFilters filters = uiState.filters;
            if (filters != null) {
                filterState.searchText = filters.searchText == null ? "" : filters.searchText;
                searchField.setText(filterState.searchText);
                filterState.hideDone = filters.hideDone;
                filterState.hideTagged = filters.hideTagged;
                filterState.onlyError = filters.onlyError;
                filterState.onlyLeak = filters.onlyLeak;
                filterState.onlyReflected = filters.onlyReflected;
                filterState.onlyDiscovered = filters.onlyDiscovered;
                filterState.priorityMode = filters.priorityMode;
                filterState.pathPrefix = filters.pathPrefix == null ? "" : filters.pathPrefix;
                filterState.searchIncludeRaw = filters.searchIncludeRaw;

                onlyUntestedCheck.setSelected(filters.hideDone);
                if (hideDoneToggle != null) {
                    hideDoneToggle.setSelected(filters.hideDone);
                }
                hideTaggedCheck.setSelected(filters.hideTagged);
                if (hideTaggedToggle != null) {
                    hideTaggedToggle.setSelected(filters.hideTagged);
                }
                onlyErrorCheck.setSelected(filters.onlyError);
                onlyLeakCheck.setSelected(filters.onlyLeak);
                onlyReflectedCheck.setSelected(filters.onlyReflected);
                onlyDiscoveredCheck.setSelected(filters.onlyDiscovered);
                priorityCombo.setSelectedIndex(filters.priorityMode);
                searchRawCheck.setSelected(filters.searchIncludeRaw);
                selectedPath = filterState.pathPrefix;
            }

            if (uiState.exportColumns != null) {
                lastExportColumns = new ArrayList<>(uiState.exportColumns);
            }
        } finally {
            suppressFilterUpdate = false;
            suppressUiStateUpdate = false;
        }
        applyDividerLocations(uiState);
        applyFilters();
    }

    private void applyDividerLocations(Config.UiState uiState) {
        if (uiState == null) {
            return;
        }
        int treeLocation = uiState.treeDividerLocation;
        int previewLocation = uiState.previewDividerLocation;
        int verticalLocation = uiState.verticalDividerLocation;
        SwingUtilities.invokeLater(() -> {
            suppressUiStateUpdate = true;
            try {
                if (treeSplit != null && treeLocation > 0) {
                    treeSplit.setDividerLocation(treeLocation);
                }
                if (previewSplit != null && previewLocation > 0) {
                    previewSplit.setDividerLocation(previewLocation);
                }
                if (verticalSplit != null && verticalLocation > 0) {
                    verticalSplit.setDividerLocation(verticalLocation);
                }
            } finally {
                suppressUiStateUpdate = false;
            }
        });
    }

    private void requestImportSitemap() {
        String prefix = javax.swing.JOptionPane.showInputDialog(this, "URL prefix (empty = all):");
        if (prefix == null) {
            return;
        }
        controller.onImportSitemap(prefix.trim());
    }

    private List<String> showExportColumnsDialog() {
        List<String> all = tablePanel.getAllColumnNames();
        List<String> visible = tablePanel.getVisibleColumnNames();
        List<String> defaultSelected = lastExportColumns.isEmpty() ? visible : new ArrayList<>(lastExportColumns);
        java.util.Set<String> selectedSet = new java.util.HashSet<>();
        for (String name : defaultSelected) {
            if (name != null && all.contains(name)) {
                selectedSet.add(name);
            }
        }
        if (selectedSet.isEmpty()) {
            selectedSet.addAll(visible);
        }

        Config.UiState uiState = config == null ? null : config.uiState;
        java.util.Map<String, List<String>> presets = uiState == null || uiState.exportPresets == null
                ? new java.util.LinkedHashMap<>()
                : new java.util.LinkedHashMap<>(uiState.exportPresets);

        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this), "Export Columns");
        dialog.setModal(true);
        dialog.setLayout(new BorderLayout());

        JPanel listPanel = new JPanel(new GridLayout(0, 1));
        java.util.LinkedHashMap<String, JCheckBox> boxes = new java.util.LinkedHashMap<>();
        for (String name : all) {
            JCheckBox box = new JCheckBox(name, selectedSet.contains(name));
            boxes.put(name, box);
            listPanel.add(box);
        }

        JScrollPane scroll = new JScrollPane(listPanel);
        dialog.add(scroll, BorderLayout.CENTER);

        JButton selectAll = new JButton("Select All");
        selectAll.addActionListener(e -> {
            for (JCheckBox box : boxes.values()) {
                box.setSelected(true);
            }
        });

        JButton clearAll = new JButton("Clear");
        clearAll.addActionListener(e -> {
            for (JCheckBox box : boxes.values()) {
                box.setSelected(false);
            }
        });

        JButton loadPreset = new JButton("Load Preset");
        loadPreset.addActionListener(e -> {
            if (presets.isEmpty()) {
                UiUtils.showMessage(dialog, "No presets available.");
                return;
            }
            Object choice = JOptionPane.showInputDialog(
                    dialog,
                    "Select preset:",
                    "Load Preset",
                    JOptionPane.PLAIN_MESSAGE,
                    null,
                    presets.keySet().toArray(new String[0]),
                    null
            );
            if (choice == null) {
                return;
            }
            List<String> cols = presets.get(choice.toString());
            if (cols == null) {
                return;
            }
            java.util.Set<String> presetSet = new java.util.HashSet<>(cols);
            for (Map.Entry<String, JCheckBox> entry : boxes.entrySet()) {
                entry.getValue().setSelected(presetSet.contains(entry.getKey()));
            }
        });

        JButton savePreset = new JButton("Save Preset");
        savePreset.addActionListener(e -> {
            List<String> columns = new ArrayList<>();
            for (Map.Entry<String, JCheckBox> entry : boxes.entrySet()) {
                if (entry.getValue().isSelected()) {
                    columns.add(entry.getKey());
                }
            }
            if (columns.isEmpty()) {
                UiUtils.showMessage(dialog, "Please select at least one column.");
                return;
            }
            String name = JOptionPane.showInputDialog(dialog, "Preset name:");
            if (name == null) {
                return;
            }
            String trimmed = name.trim();
            if (trimmed.isEmpty()) {
                return;
            }
            presets.put(trimmed, new ArrayList<>(columns));
            persistExportPresets(presets);
            UiUtils.showMessage(dialog, "Preset saved: " + trimmed);
        });

        JButton renamePreset = new JButton("Rename Preset");
        renamePreset.addActionListener(e -> {
            if (presets.isEmpty()) {
                UiUtils.showMessage(dialog, "No presets available.");
                return;
            }
            Object choice = JOptionPane.showInputDialog(
                    dialog,
                    "Select preset:",
                    "Rename Preset",
                    JOptionPane.PLAIN_MESSAGE,
                    null,
                    presets.keySet().toArray(new String[0]),
                    null
            );
            if (choice == null) {
                return;
            }
            String oldName = choice.toString();
            String newName = JOptionPane.showInputDialog(dialog, "New preset name:", oldName);
            if (newName == null) {
                return;
            }
            String trimmed = newName.trim();
            if (trimmed.isEmpty()) {
                return;
            }
            if (!oldName.equals(trimmed) && presets.containsKey(trimmed)) {
                UiUtils.showMessage(dialog, "Preset name already exists.");
                return;
            }
            List<String> cols = presets.remove(oldName);
            presets.put(trimmed, cols == null ? new ArrayList<>() : cols);
            persistExportPresets(presets);
            UiUtils.showMessage(dialog, "Preset renamed: " + trimmed);
        });

        JButton deletePreset = new JButton("Delete Preset");
        deletePreset.addActionListener(e -> {
            if (presets.isEmpty()) {
                UiUtils.showMessage(dialog, "No presets available.");
                return;
            }
            Object choice = JOptionPane.showInputDialog(
                    dialog,
                    "Select preset:",
                    "Delete Preset",
                    JOptionPane.PLAIN_MESSAGE,
                    null,
                    presets.keySet().toArray(new String[0]),
                    null
            );
            if (choice == null) {
                return;
            }
            String name = choice.toString();
            presets.remove(name);
            persistExportPresets(presets);
            UiUtils.showMessage(dialog, "Preset deleted: " + name);
        });

        final java.util.concurrent.atomic.AtomicReference<List<String>> selected =
                new java.util.concurrent.atomic.AtomicReference<>(null);
        JButton export = new JButton("Export");
        export.addActionListener(e -> {
            List<String> columns = new ArrayList<>();
            for (Map.Entry<String, JCheckBox> entry : boxes.entrySet()) {
                if (entry.getValue().isSelected()) {
                    columns.add(entry.getKey());
                }
            }
            if (columns.isEmpty()) {
                UiUtils.showMessage(dialog, "Please select at least one column.");
                return;
            }
            selected.set(columns);
            lastExportColumns = new ArrayList<>(columns);
            scheduleUiStateSave();
            dialog.dispose();
        });

        JButton cancel = new JButton("Cancel");
        cancel.addActionListener(e -> dialog.dispose());

        JPanel leftActions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        leftActions.add(selectAll);
        leftActions.add(clearAll);
        leftActions.add(loadPreset);
        leftActions.add(savePreset);
        leftActions.add(renamePreset);
        leftActions.add(deletePreset);

        JPanel rightActions = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        rightActions.add(export);
        rightActions.add(cancel);

        JPanel bottom = new JPanel(new BorderLayout());
        bottom.add(leftActions, BorderLayout.WEST);
        bottom.add(rightActions, BorderLayout.EAST);
        dialog.add(bottom, BorderLayout.SOUTH);

        dialog.setSize(520, 460);
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);

        return selected.get();
    }

    private void togglePause() {
        paused = !paused;
        pauseButton.setText(paused ? "Resume" : "Pause");
        controller.onPauseToggled(paused);
    }

    public void setStatus(String text) {
        SwingUtilities.invokeLater(() -> statusLabel.setText(text == null ? "" : text));
    }

    public void setTechStack(String text) {
        SwingUtilities.invokeLater(() -> techLabel.setText(text == null ? "" : text));
    }

    public List<GroupEntry> getDisplayedRows() {
        return new ArrayList<>(currentRows);
    }

    private void showSample(GroupEntry entry) {
        if (entry == null) {
            requestArea.setText("");
            responseArea.setText("");
            return;
        }
        requestArea.setText(entry.getSampleRequest());
        responseArea.setText(entry.getSampleResponse());
        requestArea.setCaretPosition(0);
        responseArea.setCaretPosition(0);
    }

    private void applyScopeNow() {
        if (suppressScopeUpdate) {
            return;
        }
        controller.onScopeUpdated(onlyInScopeCheck.isSelected(), allowlistField.getText());
    }

    private void scheduleScopeUpdate() {
        if (suppressScopeUpdate) {
            return;
        }
        allowlistDebouncer.call(() -> SwingUtilities.invokeLater(this::applyScopeNow));
    }

    private void resetFilters() {
        suppressFilterUpdate = true;
        searchField.setText("");
        onlyUntestedCheck.setSelected(false);
        hideTaggedCheck.setSelected(false);
        onlyErrorCheck.setSelected(false);
        onlyLeakCheck.setSelected(false);
        onlyReflectedCheck.setSelected(false);
        onlyDiscoveredCheck.setSelected(false);
        searchRawCheck.setSelected(false);
        if (hideDoneToggle != null) {
            hideDoneToggle.setSelected(false);
        }
        if (hideTaggedToggle != null) {
            hideTaggedToggle.setSelected(false);
        }
        priorityCombo.setSelectedIndex(0);
        filterState.searchText = "";
        filterState.hideDone = false;
        filterState.hideTagged = false;
        filterState.onlyError = false;
        filterState.onlyLeak = false;
        filterState.onlyReflected = false;
        filterState.onlyDiscovered = false;
        filterState.priorityMode = 0;
        filterState.searchIncludeRaw = false;
        selectedPath = "";
        filterState.pathPrefix = "";
        suppressFilterUpdate = false;
        if (treeModel != null) {
            Object root = treeModel.getRoot();
            if (root instanceof DefaultMutableTreeNode) {
                TreePath path = new TreePath(((DefaultMutableTreeNode) root).getPath());
                functionTree.setSelectionPath(path);
            }
        }
        applyFilters();
        scheduleUiStateSave();
    }

    private JPopupMenu buildFilterPopup() {
        JPopupMenu menu = new JPopupMenu();
        JPanel panel = new JPanel(new GridLayout(0, 1));
        panel.add(onlyUntestedCheck);
        panel.add(hideTaggedCheck);
        panel.add(onlyErrorCheck);
        panel.add(onlyLeakCheck);
        panel.add(onlyReflectedCheck);
        panel.add(onlyDiscoveredCheck);

        JPanel priorityRow = new JPanel(new FlowLayout(FlowLayout.LEFT));
        priorityRow.add(new JLabel("Priority:"));
        priorityRow.add(priorityCombo);
        panel.add(priorityRow);

        JButton resetButton = new JButton("Reset Filters");
        resetButton.addActionListener(e -> resetFilters());
        panel.add(resetButton);

        menu.add(panel);
        return menu;
    }

    private void showColumnSettings() {
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this));
        dialog.setTitle("Column Settings");
        dialog.setLayout(new BorderLayout());

        JPanel listPanel = new JPanel(new GridLayout(0, 1));
        JCheckBox compactToggle = new JCheckBox("Compact View");
        compactToggle.setSelected(compactViewCheck.isSelected());
        compactToggle.addActionListener(e -> {
            boolean selected = compactToggle.isSelected();
            compactViewCheck.setSelected(selected);
            tablePanel.setCompactView(selected);
        });
        listPanel.add(compactToggle);

        for (String name : tablePanel.getAllColumnNames()) {
            JCheckBox checkbox = new JCheckBox(name, tablePanel.isColumnVisible(name));
            checkbox.addActionListener(e -> tablePanel.setColumnVisible(name, checkbox.isSelected()));
            listPanel.add(checkbox);
        }

        JScrollPane scrollPane = new JScrollPane(listPanel);
        dialog.add(scrollPane, BorderLayout.CENTER);

        JButton close = new JButton("Close");
        close.addActionListener(e -> dialog.dispose());
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        actions.add(close);
        dialog.add(actions, BorderLayout.SOUTH);

        dialog.setSize(320, 420);
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);
    }

    private void showVulnColumnsDialog() {
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this));
        dialog.setTitle("Vuln Columns");
        dialog.setLayout(new BorderLayout());

        javax.swing.DefaultListModel<String> model = new javax.swing.DefaultListModel<>();
        for (String col : controller.getConfig().vulnColumns) {
            model.addElement(col);
        }
        javax.swing.JList<String> list = new javax.swing.JList<>(model);
        list.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
        dialog.add(new JScrollPane(list), BorderLayout.CENTER);

        JButton add = new JButton("Add");
        add.addActionListener(e -> {
            String name = javax.swing.JOptionPane.showInputDialog(dialog, "Column name:");
            if (name == null) {
                return;
            }
            String trimmed = name.trim();
            if (trimmed.isEmpty()) {
                return;
            }
            if (!model.contains(trimmed)) {
                model.addElement(trimmed);
            }
        });

        JButton edit = new JButton("Edit");
        edit.addActionListener(e -> {
            int idx = list.getSelectedIndex();
            if (idx < 0) {
                return;
            }
            String current = model.get(idx);
            String name = javax.swing.JOptionPane.showInputDialog(dialog, "Rename column:", current);
            if (name == null) {
                return;
            }
            String trimmed = name.trim();
            if (trimmed.isEmpty()) {
                return;
            }
            if (!trimmed.equalsIgnoreCase(current) && model.contains(trimmed)) {
                return;
            }
            model.set(idx, trimmed);
        });

        JButton remove = new JButton("Remove");
        remove.addActionListener(e -> {
            int idx = list.getSelectedIndex();
            if (idx >= 0) {
                model.remove(idx);
            }
        });

        JPanel leftActions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        leftActions.add(add);
        leftActions.add(edit);
        leftActions.add(remove);

        JButton apply = new JButton("Apply");
        apply.addActionListener(e -> {
            List<String> columns = new ArrayList<>();
            for (int i = 0; i < model.size(); i++) {
                String value = model.get(i);
                if (value != null && !value.trim().isEmpty() && !columns.contains(value.trim())) {
                    columns.add(value.trim());
                }
            }
            controller.onVulnColumnsUpdated(columns);
            dialog.dispose();
        });

        JButton cancel = new JButton("Close");
        cancel.addActionListener(e -> dialog.dispose());

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        actions.add(apply);
        actions.add(cancel);

        JPanel bottom = new JPanel(new BorderLayout());
        bottom.add(leftActions, BorderLayout.WEST);
        bottom.add(actions, BorderLayout.EAST);
        dialog.add(bottom, BorderLayout.SOUTH);

        dialog.setSize(520, 380);
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);
    }

    private String joinAllowlist(List<String> allowlist) {
        if (allowlist == null || allowlist.isEmpty()) {
            return "";
        }
        return String.join(", ", allowlist);
    }

    private void rebuildTree() {
        DefaultMutableTreeNode root = new DefaultMutableTreeNode(new TreeNodeData("All", ""));
        Map<String, DefaultMutableTreeNode> nodeMap = new HashMap<>();
        nodeMap.put("", root);

        for (GroupEntry entry : cachedGroups) {
            String path = entry.getFunctionPath();
            if (path == null || path.isEmpty() || "/".equals(path)) {
                continue;
            }
            String[] segments = path.split("/");
            StringBuilder currentPath = new StringBuilder();
            DefaultMutableTreeNode parent = root;
            for (String segment : segments) {
                if (segment.isEmpty()) {
                    continue;
                }
                currentPath.append('/').append(segment);
                String fullPath = currentPath.toString();
                DefaultMutableTreeNode node = nodeMap.get(fullPath);
                if (node == null) {
                    node = new DefaultMutableTreeNode(new TreeNodeData(segment, fullPath));
                    parent.add(node);
                    nodeMap.put(fullPath, node);
                }
                parent = node;
            }
        }

        treeModel = new DefaultTreeModel(root);
        functionTree.setModel(treeModel);
        restoreTreeSelection(nodeMap);
    }

    private void restoreTreeSelection(Map<String, DefaultMutableTreeNode> nodeMap) {
        String key = selectedPath == null ? "" : selectedPath;
        DefaultMutableTreeNode node = nodeMap.get(key);
        if (node == null) {
            node = nodeMap.get("");
            selectedPath = "";
            filterState.pathPrefix = "";
        }
        if (node != null) {
            TreePath path = new TreePath(node.getPath());
            functionTree.setSelectionPath(path);
        }
    }

    private void expandAll(JTree tree, boolean expand) {
        Object root = tree.getModel().getRoot();
        if (root instanceof TreeNode) {
            expandAll(tree, new TreePath(root), expand);
        }
    }

    private void expandAll(JTree tree, TreePath parent, boolean expand) {
        TreeNode node = (TreeNode) parent.getLastPathComponent();
        if (node.getChildCount() >= 0) {
            for (int i = 0; i < node.getChildCount(); i++) {
                TreeNode child = node.getChildAt(i);
                TreePath path = parent.pathByAddingChild(child);
                expandAll(tree, path, expand);
            }
        }
        if (expand) {
            tree.expandPath(parent);
        } else {
            tree.collapsePath(parent);
        }
    }

    private void copySelectedTreePath() {
        TreePath path = functionTree.getSelectionPath();
        if (path == null) {
            return;
        }
        Object node = path.getLastPathComponent();
        if (!(node instanceof DefaultMutableTreeNode)) {
            return;
        }
        Object userObject = ((DefaultMutableTreeNode) node).getUserObject();
        if (userObject instanceof TreeNodeData) {
            UiUtils.copyToClipboard(((TreeNodeData) userObject).fullPath);
        }
    }

    private static final class TreeNodeData {
        private final String name;
        private final String fullPath;

        private TreeNodeData(String name, String fullPath) {
            this.name = name;
            this.fullPath = fullPath;
        }

        @Override
        public String toString() {
            return name;
        }
    }
}
