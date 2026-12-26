package pathpollution;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import burp.api.montoya.ui.editor.RawEditor;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Lists findings. Works in Community Edition, which has no issue list. */
final class ResultsTab {

    private final List<Finding> findings = new ArrayList<>();
    private final DefaultTableModel model = new DefaultTableModel(new String[] {"URL", "Parameter", "Verdict"}, 0) {
        @Override
        public boolean isCellEditable(int row, int column) {
            return false;
        }
    };
    private final JPanel root = new JPanel(new BorderLayout());

    ResultsTab(MontoyaApi api, Runnable cancel) {
        JTable table = new JTable(model);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        DefaultTableCellRenderer plainText = new DefaultTableCellRenderer();
        plainText.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, plainText);

        RawEditor details = api.userInterface().createRawEditor(EditorOptions.READ_ONLY, EditorOptions.WRAP_LINES);
        HttpRequestEditor request = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        HttpResponseEditor response = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        table.getSelectionModel().addListSelectionListener(event -> {
            int row = table.getSelectedRow();
            if (event.getValueIsAdjusting() || row < 0) {
                return;
            }
            Finding finding = findings.get(row);
            details.setContents(ByteArray.byteArray(finding.description().getBytes(StandardCharsets.UTF_8)));
            request.setRequest(finding.evidence().request());
            response.setResponse(finding.evidence().response());
        });

        JSplitPane messages = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, request.uiComponent(), response.uiComponent());
        messages.setResizeWeight(0.5);
        JPanel detailsPane = new JPanel(new BorderLayout());
        detailsPane.add(details.uiComponent());
        detailsPane.setPreferredSize(new Dimension(800, 250));
        JSplitPane lower = new JSplitPane(JSplitPane.VERTICAL_SPLIT, detailsPane, messages);
        lower.setResizeWeight(0.35);
        JScrollPane tablePane = new JScrollPane(table);
        tablePane.setPreferredSize(new Dimension(800, 130));
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tablePane, lower);
        split.setResizeWeight(0.15);

        JButton cancelButton = new JButton("Cancel checks");
        cancelButton.addActionListener(event -> cancel.run());
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        toolbar.add(cancelButton);
        toolbar.add(new JLabel("Start a check from the context menu of any request."));

        root.add(toolbar, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
    }

    JComponent component() {
        return root;
    }

    /** Must be called on the Swing thread. */
    void add(Finding finding) {
        findings.add(finding);
        model.addRow(new Object[] {finding.url(), finding.parameter(), finding.result().verdict().label()});
    }
}
