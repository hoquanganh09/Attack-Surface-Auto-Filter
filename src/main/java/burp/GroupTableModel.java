package burp;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

public class GroupTableModel extends AbstractTableModel {
    private static final String[] BASE_COLUMNS = new String[] {
            "No", "Function", "Method", "Status", "Size", "Type", "Priority", "Source", "Reason",
            "URL (Clean)", "URL (Raw)", "Hints", "Note"
    };

    private final List<GroupEntry> rows = new ArrayList<>();
    private final List<String> vulnColumns = new ArrayList<>();
    private final List<String> noiseParams = new ArrayList<>();

    public void setRows(List<GroupEntry> entries) {
        rows.clear();
        if (entries != null) {
            for (GroupEntry entry : entries) {
                entry.syncVulnColumns(vulnColumns);
                rows.add(entry);
            }
        }
        fireTableDataChanged();
    }

    public void setVulnColumns(List<String> columns) {
        vulnColumns.clear();
        if (columns != null) {
            vulnColumns.addAll(columns);
        }
        for (GroupEntry entry : rows) {
            entry.syncVulnColumns(vulnColumns);
        }
        fireTableStructureChanged();
    }

    public void setNoiseParams(List<String> params) {
        noiseParams.clear();
        if (params != null) {
            noiseParams.addAll(params);
        }
        fireTableDataChanged();
    }

    public List<String> getVulnColumns() {
        return new ArrayList<>(vulnColumns);
    }

    public GroupEntry getGroupAt(int rowIndex) {
        if (rowIndex < 0 || rowIndex >= rows.size()) {
            return null;
        }
        return rows.get(rowIndex);
    }

    public void setDoneForRows(int[] rowIndices, boolean done) {
        if (rowIndices == null || rowIndices.length == 0) {
            return;
        }
        int min = Integer.MAX_VALUE;
        int max = -1;
        for (int rowIndex : rowIndices) {
            GroupEntry entry = getGroupAt(rowIndex);
            if (entry != null) {
                entry.setDone(done);
                min = Math.min(min, rowIndex);
                max = Math.max(max, rowIndex);
            }
        }
        if (max >= 0) {
            fireTableRowsUpdated(min, max);
        }
    }

    public void setNoteForRows(int[] rowIndices, String note) {
        if (rowIndices == null || rowIndices.length == 0) {
            return;
        }
        int min = Integer.MAX_VALUE;
        int max = -1;
        for (int rowIndex : rowIndices) {
            GroupEntry entry = getGroupAt(rowIndex);
            if (entry != null) {
                entry.setNote(note == null ? "" : note);
                min = Math.min(min, rowIndex);
                max = Math.max(max, rowIndex);
            }
        }
        if (max >= 0) {
            fireTableRowsUpdated(min, max);
        }
    }

    public void setFunctionLabelForRows(int[] rowIndices, String label) {
        if (rowIndices == null || rowIndices.length == 0) {
            return;
        }
        int min = Integer.MAX_VALUE;
        int max = -1;
        for (int rowIndex : rowIndices) {
            GroupEntry entry = getGroupAt(rowIndex);
            if (entry != null) {
                entry.setFunctionDisplay(label == null ? "" : label);
                min = Math.min(min, rowIndex);
                max = Math.max(max, rowIndex);
            }
        }
        if (max >= 0) {
            fireTableRowsUpdated(min, max);
        }
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return BASE_COLUMNS.length + vulnColumns.size() + 1;
    }

    @Override
    public String getColumnName(int column) {
        if (column < BASE_COLUMNS.length) {
            return BASE_COLUMNS[column];
        }
        int vulnIndex = column - BASE_COLUMNS.length;
        if (vulnIndex < vulnColumns.size()) {
            return vulnColumns.get(vulnIndex);
        }
        return "Done";
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        if (isVulnColumn(columnIndex) || isDoneColumn(columnIndex)) {
            return Boolean.class;
        }
        if (columnIndex == 0 || columnIndex == 3 || columnIndex == 4) {
            return Integer.class;
        }
        return String.class;
    }

    @Override
    public boolean isCellEditable(int rowIndex, int columnIndex) {
        return isNoteColumn(columnIndex) || isFunctionColumn(columnIndex)
                || isVulnColumn(columnIndex) || isDoneColumn(columnIndex);
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        GroupEntry entry = rows.get(rowIndex);
        if (columnIndex < BASE_COLUMNS.length) {
            switch (columnIndex) {
                case 0:
                    return rowIndex + 1;
                case 1:
                    return entry.getFunctionDisplay();
                case 2:
                    return entry.getMethod();
                case 3:
                    return entry.getResponseStatusCode();
                case 4:
                    return entry.getResponseSizeBytes();
                case 5:
                    return entry.getResponseContentType();
                case 6:
                    return entry.getPriority();
                case 7:
                    return entry.getSource();
                case 8:
                    return entry.getReasons();
                case 9:
                    return entry.getCleanUrl(noiseParams);
                case 10:
                    return entry.getExampleUrl();
                case 11:
                    return entry.getHints();
                case 12:
                    return entry.getDisplayNote();
                default:
                    return "";
            }
        }
        if (isVulnColumn(columnIndex)) {
            String name = getColumnName(columnIndex);
            return entry.getVulnValue(name);
        }
        if (isDoneColumn(columnIndex)) {
            return entry.isDone();
        }
        return "";
    }

    @Override
    public void setValueAt(Object aValue, int rowIndex, int columnIndex) {
        GroupEntry entry = rows.get(rowIndex);
        if (isFunctionColumn(columnIndex)) {
            entry.setFunctionDisplay(aValue == null ? "" : aValue.toString());
        } else if (isNoteColumn(columnIndex)) {
            entry.setNote(aValue == null ? "" : aValue.toString());
        } else if (isVulnColumn(columnIndex) && aValue instanceof Boolean) {
            entry.setVulnValue(getColumnName(columnIndex), (Boolean) aValue);
        } else if (isDoneColumn(columnIndex) && aValue instanceof Boolean) {
            entry.setDone((Boolean) aValue);
        }
        fireTableRowsUpdated(rowIndex, rowIndex);
    }

    private boolean isVulnColumn(int columnIndex) {
        return columnIndex >= BASE_COLUMNS.length && columnIndex < BASE_COLUMNS.length + vulnColumns.size();
    }

    private boolean isDoneColumn(int columnIndex) {
        return columnIndex == BASE_COLUMNS.length + vulnColumns.size();
    }

    private boolean isNoteColumn(int columnIndex) {
        return "Note".equals(getColumnName(columnIndex));
    }

    private boolean isFunctionColumn(int columnIndex) {
        return "Function".equals(getColumnName(columnIndex));
    }
}
