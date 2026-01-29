package burp;

import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.util.List;

public final class ExampleDialog {
    private ExampleDialog() {
    }

    public static void showDialog(Component parent, GroupEntry entry) {
        JDialog dialog = new JDialog();
        dialog.setTitle("Examples - " + entry.getSignature());
        dialog.setModal(true);
        dialog.setLayout(new BorderLayout());

        List<String> examples = entry.getExampleUrls();
        JList<String> list = new JList<>(examples.toArray(new String[0]));
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        dialog.add(new JScrollPane(list), BorderLayout.CENTER);

        JButton copySelected = new JButton("Copy selected");
        copySelected.addActionListener(e -> {
            String value = list.getSelectedValue();
            if (value != null) {
                UiUtils.copyToClipboard(value);
            }
        });

        JButton copyAll = new JButton("Copy all");
        copyAll.addActionListener(e -> {
            UiUtils.copyToClipboard(String.join("\n", examples));
        });

        JButton close = new JButton("Close");
        close.addActionListener(e -> dialog.dispose());

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(copySelected);
        buttons.add(copyAll);
        buttons.add(close);

        dialog.add(buttons, BorderLayout.SOUTH);
        dialog.setSize(700, 300);
        dialog.setLocationRelativeTo(parent);
        dialog.setVisible(true);
    }
}
