package nl.resync.supaauthz;

import burp.api.montoya.ui.settings.SettingsPanel;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The org and role rules as a panel in Burp's Settings window (registered with
 * {@code registerSettingsPanel}). The rules themselves stay in the Burp project
 * (see {@link AccessPolicy}): this panel only edits them.
 *
 * <p>There is no OK button in Burp's Settings, so a field is applied when Enter
 * is pressed or the field loses focus. The panel follows the policy: a change
 * made elsewhere (a right-click mark) shows up here.
 */
final class PolicySettingsPanel implements SettingsPanel {

    private final AccessPolicy policy;
    private final JPanel root = new JPanel(new BorderLayout());
    private final JTextField ranking = new JTextField(30);
    private final JTextField globals = new JTextField(30);
    private final JTextField claim = new JTextField(30);
    private final DefaultListModel<String> sharedModel = new DefaultListModel<>();
    private final JList<String> sharedList = new JList<>(sharedModel);
    private List<String> sharedKeys = new ArrayList<>();

    PolicySettingsPanel(AccessPolicy policy) {
        this.policy = policy;
        build();
        reload(null);
        policy.addListener(() -> SwingUtilities.invokeLater(() -> reload(null)));
    }

    @Override
    public JComponent uiComponent() {
        return root;
    }

    @Override
    public Set<String> keywords() {
        return Set.of("SupaAuthz", "Supabase", "RLS", "org", "roles", "role ranking", "global roles", "tenant", "JWT claim");
    }

    private void build() {
        JPanel p = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.anchor = GridBagConstraints.WEST;
        g.insets = new Insets(3, 3, 3, 3);
        g.fill = GridBagConstraints.HORIZONTAL;
        int y = 0;

        g.gridx = 0; g.gridy = y++; g.gridwidth = 2;
        JLabel intro = new JLabel("Org and role rules for multi-org apps. Stored in this Burp project. "
                + "Press Enter or leave a field to apply it.");
        p.add(intro, g);

        y = row(p, g, y, "Role ranking within an org (low < high):", ranking,
                "e.g. employee < manager < admin. Roles as shown in the identities table (case-insensitive).");
        y = row(p, g, y, "Global roles (comma separated):", globals,
                "e.g. global_admin, superadmin. Identities with these roles may access everything.");
        y = row(p, g, y, "Org from JWT claim path (optional):", claim,
                "e.g. app_metadata.org_id or org_ids. Most Lovable apps keep membership in a table: type orgs by hand then.");

        g.gridx = 0; g.gridy = y++; g.gridwidth = 2;
        p.add(new JLabel("Shared within org (peers may read each other's rows):"), g);
        g.gridy = y++;
        sharedList.setVisibleRowCount(5);
        p.add(new JScrollPane(sharedList), g);
        g.gridy = y++;
        g.fill = GridBagConstraints.NONE;
        JButton remove = new JButton("Remove selected");
        remove.addActionListener(e -> {
            List<String> gone = new ArrayList<>();
            for (int i : sharedList.getSelectedIndices()) if (i < sharedKeys.size()) gone.add(sharedKeys.get(i));
            for (String k : gone) policy.unmarkOrgShared(k);
        });
        p.add(remove, g);
        g.fill = GridBagConstraints.HORIZONTAL;
        g.gridy = y;
        JLabel orgNote = new JLabel("Identities without any org count as one tenant. Several orgs: comma separated. "
                + "Set orgs and Global per identity in the SupaAuthz tab.");
        orgNote.setFont(orgNote.getFont().deriveFont(Font.ITALIC));
        p.add(orgNote, g);

        bind(ranking, policy::rankingText, policy::setRanking);
        bind(globals, policy::globalRolesText, policy::setGlobalRoles);
        bind(claim, this::claimText, policy::setOrgClaimPath);

        root.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        root.add(p, BorderLayout.NORTH);
    }

    private String claimText() {
        String path = policy.orgClaimPath();
        return path == null ? "" : path;
    }

    /** Applies the field on Enter and when it loses focus, and only if it differs from the rule in force. */
    private void bind(JTextField field, Supplier<String> current, Consumer<String> apply) {
        Runnable commit = () -> {
            if (field.getText().strip().equals(current.get())) return;
            apply.accept(field.getText());
            reload(field); // shows the rule as it was understood ("a,b" becomes "a < b")
        };
        field.addActionListener(e -> commit.run());
        field.addFocusListener(new FocusAdapter() {
            @Override public void focusLost(FocusEvent e) {
                if (!e.isTemporary()) commit.run();
            }
        });
    }

    /** Follows the policy. A field being typed in is left alone, unless it was just applied. */
    private void reload(JTextField applied) {
        set(ranking, policy.rankingText(), applied);
        set(globals, policy.globalRolesText(), applied);
        set(claim, claimText(), applied);
        List<String> keys = policy.orgSharedResources();
        if (!keys.equals(sharedKeys)) {
            sharedKeys = keys;
            sharedModel.clear();
            for (String k : keys) sharedModel.addElement(PublicResources.display(k));
        }
    }

    private static void set(JTextField field, String value, JTextField applied) {
        if (field != applied && field.isFocusOwner()) return;
        if (!field.getText().equals(value)) field.setText(value);
    }

    private static int row(JPanel p, GridBagConstraints g, int y, String label, JTextField field, String hint) {
        g.gridwidth = 1;
        g.gridx = 0; g.gridy = y;
        p.add(new JLabel(label), g);
        g.gridx = 1;
        field.setToolTipText(Ui.tip(hint));
        p.add(field, g);
        g.gridx = 1; g.gridy = y + 1;
        JLabel h = new JLabel(hint);
        h.setFont(h.getFont().deriveFont(Math.max(8f, h.getFont().getSize2D() - 1f)));
        p.add(h, g);
        return y + 2;
    }
}
