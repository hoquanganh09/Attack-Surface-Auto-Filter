package burp;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.FlowLayout;

public class ConfigPanel extends JPanel {
    private final ObjectMapper mapper;
    private final AttackSurfaceController controller;
    private final JTextArea textArea;

    public ConfigPanel(ObjectMapper mapper, AttackSurfaceController controller) {
        super(new BorderLayout());
        this.mapper = mapper;
        this.controller = controller;
        this.textArea = new JTextArea();
        textArea.setTabSize(2);

        add(new JLabel("Config JSON (no comments)."), BorderLayout.NORTH);
        add(new JScrollPane(textArea), BorderLayout.CENTER);

        JButton reload = new JButton("Reload");
        reload.addActionListener(e -> loadConfig(controller.getConfig()));

        JButton save = new JButton("Save");
        save.addActionListener(e -> saveConfig());

        JButton defaults = new JButton("Reset Defaults");
        defaults.addActionListener(e -> loadConfig(Config.defaultConfig()));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        actions.add(reload);
        actions.add(defaults);
        actions.add(save);
        add(actions, BorderLayout.SOUTH);

        loadConfig(controller.getConfig());
    }

    public void loadConfig(Config config) {
        try {
            textArea.setText(mapper.writerWithDefaultPrettyPrinter().writeValueAsString(config));
            textArea.setCaretPosition(0);
        } catch (JsonProcessingException ex) {
            textArea.setText("{}");
        }
    }

    private void saveConfig() {
        try {
            Config config = mapper.readValue(textArea.getText(), Config.class);
            if (config != null) {
                config.normalize();
                controller.onConfigUpdated(config);
                UiUtils.showMessage(this, "Config saved.");
            }
        } catch (Exception ex) {
            UiUtils.showMessage(this, "Invalid JSON: " + ex.getMessage());
        }
    }
}
