package burp;

import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.datatransfer.Transferable;

import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;

public final class UiUtils {
    private UiUtils() {
    }

    public static void copyToClipboard(String text) {
        if (text == null) {
            return;
        }
        Transferable transferable = new StringSelection(text);
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(transferable, null);
    }

    public static void showMessage(java.awt.Component parent, String message) {
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(parent, message));
    }
}
