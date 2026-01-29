package burp;

import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.ListSelectionListener;
import javax.swing.event.TableModelEvent;
import javax.swing.event.TableColumnModelEvent;
import javax.swing.event.TableColumnModelListener;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableColumnModel;
import java.awt.BorderLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

public class GroupTablePanel extends JPanel {
    private final GroupTableModel model;
    private final JTable table;
    private Runnable onRowsUpdated;
    private Consumer<GroupEntry> onSelectionChanged;
    private boolean suppressRowUpdate = false;
    private boolean compactView = false;
    private final Map<String, TableColumn> columnByName = new HashMap<>();
    private final List<String> columnOrder = new ArrayList<>();
    private final Set<String> manualHidden = new HashSet<>();
    private final Set<String> compactHidden = new HashSet<>();
    private static final Map<String, Integer> COLUMN_WIDTHS = buildColumnWidths();
    private NoiseRuleListener noiseRuleListener;
    private ColumnVisibilityListener columnVisibilityListener;
    private final List<String> noiseParams = new ArrayList<>();
    private boolean suppressColumnState = false;

    public GroupTablePanel() {
        super(new BorderLayout());
        this.model = new GroupTableModel();
        this.table = new JTable(model);
        table.setAutoCreateColumnsFromModel(false);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);

        TableCellRenderer objectRenderer = table.getDefaultRenderer(Object.class);
        TableCellRenderer booleanRenderer = table.getDefaultRenderer(Boolean.class);
        table.setDefaultRenderer(Object.class, new LeakHighlightRenderer(model, objectRenderer));
        table.setDefaultRenderer(Boolean.class, new LeakHighlightRenderer(model, booleanRenderer));

        model.addTableModelListener(e -> {
            if (e.getFirstRow() == TableModelEvent.HEADER_ROW) {
                rebuildColumns();
                return;
            }
            if (suppressRowUpdate) {
                return;
            }
            if (onRowsUpdated != null) {
                onRowsUpdated.run();
            }
        });

        table.getSelectionModel().addListSelectionListener(new ListSelectionListener() {
            @Override
            public void valueChanged(ListSelectionEvent e) {
                if (e.getValueIsAdjusting()) {
                    return;
                }
                if (onSelectionChanged != null) {
                    onSelectionChanged.accept(getSelectedEntry());
                }
            }
        });

        table.getColumnModel().addColumnModelListener(new TableColumnModelListener() {
            @Override
            public void columnAdded(TableColumnModelEvent e) {
            }

            @Override
            public void columnRemoved(TableColumnModelEvent e) {
            }

            @Override
            public void columnMoved(TableColumnModelEvent e) {
            }

            @Override
            public void columnMarginChanged(javax.swing.event.ChangeEvent e) {
                notifyColumnVisibilityChanged();
            }

            @Override
            public void columnSelectionChanged(ListSelectionEvent e) {
            }
        });

        add(new JScrollPane(table), BorderLayout.CENTER);

        manualHidden.add("Status");
        manualHidden.add("Size");
        manualHidden.add("Type");
        manualHidden.add("Priority");
        manualHidden.add("Source");
        manualHidden.add("Reason");
        manualHidden.add("URL (Raw)");
        manualHidden.add("Hints");

        rebuildColumns();

        JPopupMenu popupMenu = buildPopupMenu();
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && e.getButton() == MouseEvent.BUTTON1) {
                    GroupEntry entry = getSelectedEntry();
                    if (entry != null) {
                        ExampleDialog.showDialog(GroupTablePanel.this, entry);
                    }
                }
            }

            @Override
            public void mousePressed(MouseEvent e) {
                maybeShowPopup(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                maybeShowPopup(e);
            }

            private void maybeShowPopup(MouseEvent e) {
                if (e.isPopupTrigger()) {
                    int row = table.rowAtPoint(e.getPoint());
                    if (row >= 0 && row < table.getRowCount()) {
                        if (!table.isRowSelected(row)) {
                            table.setRowSelectionInterval(row, row);
                        }
                    }
                    popupMenu.show(table, e.getX(), e.getY());
                }
            }
        });
    }

    public void setRows(java.util.List<GroupEntry> entries) {
        suppressRowUpdate = true;
        try {
            model.setRows(entries);
        } finally {
            suppressRowUpdate = false;
        }
    }

    public void setVulnColumns(List<String> columns) {
        model.setVulnColumns(columns);
    }

    public void setNoiseParams(List<String> params) {
        noiseParams.clear();
        if (params != null) {
            noiseParams.addAll(params);
        }
        model.setNoiseParams(params);
    }

    public List<String> getAllColumnNames() {
        return new ArrayList<>(columnOrder);
    }

    public List<String> getVisibleColumnNames() {
        List<String> visible = new ArrayList<>();
        for (String name : columnOrder) {
            if (!isHidden(name)) {
                visible.add(name);
            }
        }
        return visible;
    }

    public boolean isColumnVisible(String name) {
        return !isHidden(name);
    }

    public void setColumnVisible(String name, boolean visible) {
        if (name == null) {
            return;
        }
        if (visible) {
            manualHidden.remove(name);
        } else {
            manualHidden.add(name);
        }
        applyColumnVisibility();
        notifyColumnVisibilityChanged();
    }

    public void setHiddenColumns(List<String> hidden) {
        manualHidden.clear();
        if (hidden != null) {
            manualHidden.addAll(hidden);
        }
        applyColumnVisibility();
        notifyColumnVisibilityChanged();
    }

    public void setColumnWidths(Map<String, Integer> widths) {
        if (widths == null || widths.isEmpty()) {
            return;
        }
        suppressColumnState = true;
        try {
            for (Map.Entry<String, Integer> entry : widths.entrySet()) {
                String name = entry.getKey();
                Integer width = entry.getValue();
                if (name == null || width == null || width <= 0) {
                    continue;
                }
                TableColumn column = columnByName.get(name);
                if (column != null) {
                    column.setPreferredWidth(width);
                    column.setWidth(width);
                }
            }
        } finally {
            suppressColumnState = false;
        }
    }

    public Map<String, Integer> getColumnWidths() {
        Map<String, Integer> widths = new HashMap<>();
        for (Map.Entry<String, TableColumn> entry : columnByName.entrySet()) {
            TableColumn column = entry.getValue();
            if (column != null) {
                widths.put(entry.getKey(), column.getWidth());
            }
        }
        return widths;
    }

    public List<String> getHiddenColumnNames() {
        return new ArrayList<>(manualHidden);
    }

    public void setCompactView(boolean compactView) {
        if (this.compactView == compactView) {
            return;
        }
        this.compactView = compactView;
        compactHidden.clear();
        if (compactView) {
            compactHidden.add("Status");
            compactHidden.add("Size");
            compactHidden.add("Type");
            compactHidden.add("Reason");
            compactHidden.add("Hints");
            compactHidden.add("URL (Raw)");
        }
        applyColumnVisibility();
        notifyColumnVisibilityChanged();
    }

    public boolean isCompactView() {
        return compactView;
    }

    public GroupEntry getSelectedEntry() {
        int row = table.getSelectedRow();
        if (row < 0) {
            return null;
        }
        return model.getGroupAt(row);
    }

    public void setOnRowsUpdated(Runnable onRowsUpdated) {
        this.onRowsUpdated = onRowsUpdated;
    }

    public void setOnSelectionChanged(Consumer<GroupEntry> onSelectionChanged) {
        this.onSelectionChanged = onSelectionChanged;
    }

    public void setNoiseRuleListener(NoiseRuleListener noiseRuleListener) {
        this.noiseRuleListener = noiseRuleListener;
    }

    public void setColumnVisibilityListener(ColumnVisibilityListener listener) {
        this.columnVisibilityListener = listener;
    }

    private void rebuildColumns() {
        table.createDefaultColumnsFromModel();
        captureColumns();
        applyColumnVisibility();
    }

    private void captureColumns() {
        columnByName.clear();
        columnOrder.clear();
        TableColumnModel columnModel = table.getColumnModel();
        for (int i = 0; i < columnModel.getColumnCount(); i++) {
            TableColumn column = columnModel.getColumn(i);
            String name = String.valueOf(column.getHeaderValue());
            columnByName.put(name, column);
        }
        for (int i = 0; i < model.getColumnCount(); i++) {
            columnOrder.add(model.getColumnName(i));
        }
    }

    private void applyColumnVisibility() {
        TableColumnModel columnModel = table.getColumnModel();
        while (columnModel.getColumnCount() > 0) {
            columnModel.removeColumn(columnModel.getColumn(0));
        }
        for (String name : columnOrder) {
            if (isHidden(name)) {
                continue;
            }
            TableColumn column = columnByName.get(name);
            if (column == null) {
                continue;
            }
            columnModel.addColumn(column);
            Integer width = COLUMN_WIDTHS.get(name);
            if (width != null) {
                column.setPreferredWidth(width);
            } else {
                column.setPreferredWidth(60);
            }
        }
    }

    private boolean isHidden(String name) {
        if (name == null) {
            return false;
        }
        return manualHidden.contains(name) || compactHidden.contains(name);
    }

    private static Map<String, Integer> buildColumnWidths() {
        Map<String, Integer> widths = new HashMap<>();
        widths.put("No", 40);
        widths.put("Function", 220);
        widths.put("Method", 70);
        widths.put("Status", 60);
        widths.put("Size", 70);
        widths.put("Type", 140);
        widths.put("Priority", 70);
        widths.put("Source", 100);
        widths.put("Reason", 220);
        widths.put("URL (Clean)", 240);
        widths.put("URL (Raw)", 240);
        widths.put("Hints", 160);
        widths.put("Note", 260);
        widths.put("Done", 60);
        return widths;
    }

    private JPopupMenu buildPopupMenu() {
        JPopupMenu menu = new JPopupMenu();

        JMenuItem copyFunction = new JMenuItem("Copy function path");
        copyFunction.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null) {
                return;
            }
            UiUtils.copyToClipboard(entry.getFunctionPath());
        });

        JMenuItem copyExample = new JMenuItem("Copy example URL");
        copyExample.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null) {
                return;
            }
            UiUtils.copyToClipboard(entry.getExampleUrl());
        });

        JMenuItem copyClean = new JMenuItem("Copy clean URL");
        copyClean.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null) {
                return;
            }
            String clean = UrlUtils.cleanUrl(entry.getExampleUrl(), noiseParams);
            UiUtils.copyToClipboard(clean);
        });

        JMenuItem markDone = new JMenuItem("Mark Done (Selected)");
        markDone.addActionListener(e -> {
            int[] rows = table.getSelectedRows();
            if (rows == null || rows.length == 0) {
                return;
            }
            model.setDoneForRows(rows, true);
        });

        JMenuItem clearDone = new JMenuItem("Clear Done (Selected)");
        clearDone.addActionListener(e -> {
            int[] rows = table.getSelectedRows();
            if (rows == null || rows.length == 0) {
                return;
            }
            model.setDoneForRows(rows, false);
        });

        JMenuItem setNote = new JMenuItem("Set Note (Selected)");
        setNote.addActionListener(e -> {
            int[] rows = table.getSelectedRows();
            if (rows == null || rows.length == 0) {
                return;
            }
            String input = JOptionPane.showInputDialog(this, "Note (empty to clear):");
            if (input == null) {
                return;
            }
            model.setNoteForRows(rows, input);
        });

        JMenuItem setFunctionLabel = new JMenuItem("Set Function Label (Selected)");
        setFunctionLabel.addActionListener(e -> {
            int[] rows = table.getSelectedRows();
            if (rows == null || rows.length == 0) {
                return;
            }
            GroupEntry entry = getSelectedEntry();
            String current = entry == null ? "" : entry.getFunctionDisplay();
            String input = JOptionPane.showInputDialog(this, "Function label:", current);
            if (input == null) {
                return;
            }
            model.setFunctionLabelForRows(rows, input);
        });

        JMenu payloadMenu = new JMenu("Generate Payloads");

        JMenuItem idor = new JMenuItem("IDOR");
        idor.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null) {
                return;
            }
            UiUtils.copyToClipboard(PayloadGenerator.idorPayloads(entry.getExampleUrl(), entry.getParamKeysSorted()));
        });

        JMenuItem xss = new JMenuItem("XSS");
        xss.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null) {
                return;
            }
            UiUtils.copyToClipboard(PayloadGenerator.xssPayloads(entry.getParamKeysSorted()));
        });

        JMenuItem sqli = new JMenuItem("SQLi");
        sqli.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null) {
                return;
            }
            UiUtils.copyToClipboard(PayloadGenerator.sqliPayloads(entry.getParamKeysSorted()));
        });

        payloadMenu.add(idor);
        payloadMenu.add(xss);
        payloadMenu.add(sqli);

        JMenu noiseMenu = new JMenu("Mark as Noise");

        JMenuItem noisePath = new JMenuItem("By Path Contains...");
        noisePath.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null || noiseRuleListener == null) {
                return;
            }
            String suggestion = entry.getNormalizedPath();
            String input = JOptionPane.showInputDialog(this, "Noise path contains:", suggestion);
            if (input == null) {
                return;
            }
            String trimmed = input.trim();
            if (trimmed.isEmpty()) {
                return;
            }
            noiseRuleListener.onNoisePath(trimmed);
        });

        JMenuItem noiseParam = new JMenuItem("By Param Key...");
        noiseParam.addActionListener(e -> {
            GroupEntry entry = getSelectedEntry();
            if (entry == null || noiseRuleListener == null) {
                return;
            }
            List<String> keys = entry.getParamKeysSorted();
            if (keys.isEmpty()) {
                UiUtils.showMessage(this, "No param keys available for this row.");
                return;
            }
            Object selected = JOptionPane.showInputDialog(
                    this,
                    "Choose param key:",
                    "Mark as Noise Param",
                    JOptionPane.PLAIN_MESSAGE,
                    null,
                    keys.toArray(new String[0]),
                    keys.get(0)
            );
            if (selected == null) {
                return;
            }
            String trimmed = selected.toString().trim();
            if (trimmed.isEmpty()) {
                return;
            }
            noiseRuleListener.onNoiseParam(trimmed);
        });

        noiseMenu.add(noisePath);
        noiseMenu.add(noiseParam);

        menu.add(copyFunction);
        menu.add(copyExample);
        menu.add(copyClean);
        menu.add(markDone);
        menu.add(clearDone);
        menu.add(setNote);
        menu.add(setFunctionLabel);
        menu.add(payloadMenu);
        menu.add(noiseMenu);

        return menu;
    }

    private void notifyColumnVisibilityChanged() {
        if (suppressColumnState) {
            return;
        }
        if (columnVisibilityListener != null) {
            columnVisibilityListener.onColumnVisibilityChanged();
        }
    }

    public interface NoiseRuleListener {
        void onNoisePath(String pathContains);
        void onNoiseParam(String paramKey);
    }

    public interface ColumnVisibilityListener {
        void onColumnVisibilityChanged();
    }
}
