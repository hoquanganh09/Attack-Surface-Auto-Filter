package burp;

import javax.swing.JTable;
import javax.swing.table.TableCellRenderer;
import java.awt.Color;
import java.awt.Component;

public class LeakHighlightRenderer implements TableCellRenderer {
    private final GroupTableModel model;
    private final TableCellRenderer delegate;
    private final Color leakColor = new Color(255, 220, 220);
    private final Color errorColor = new Color(255, 235, 210);
    private final Color reflectedColor = new Color(255, 250, 205);
    private final Color discoveredColor = new Color(235, 235, 235);

    public LeakHighlightRenderer(GroupTableModel model, TableCellRenderer delegate) {
        this.model = model;
        this.delegate = delegate;
    }

    @Override
    public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                   boolean hasFocus, int row, int column) {
        Component component = delegate.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
        if (!isSelected) {
            GroupEntry entry = model.getGroupAt(row);
            if (entry != null && entry.hasLeak()) {
                component.setBackground(leakColor);
            } else if (entry != null && entry.hasError()) {
                component.setBackground(errorColor);
            } else if (entry != null && entry.hasReflected()) {
                component.setBackground(reflectedColor);
            } else if (entry != null && entry.isDiscovered()) {
                component.setBackground(discoveredColor);
            } else {
                component.setBackground(table.getBackground());
            }
        }
        return component;
    }
}
