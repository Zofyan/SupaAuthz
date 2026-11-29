package nl.resync.supaauthz;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** The "SupaAuthz" suite tab: settings, discovered identities, and findings. */
public final class SupaAuthzTab {

    private final MontoyaApi api;
    private final IdentityStore identities;
    private final SupabaseDetector detector;
    private final Projects projects;
    private final AuthzEngine engine;
    private final PublicResources publicResources;
    private final AccessPolicy policy;
    private final FindingView view;
    private final CoverageTracker coverage;
    private final CoveragePanel coveragePanel;
    private final JTabbedPane resultsTabs = new JTabbedPane();

    /** Findings filter set from the Coverage tab (null = no filter). */
    private String filterResource, filterPattern, filterColumn;
    private final JLabel filterLabel = new JLabel();
    private final JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));

    private final JPanel root = new JPanel(new BorderLayout());

    private final FindingsModel findingsModel = new FindingsModel();
    private final IdentitiesModel identitiesModel = new IdentitiesModel();
    private final JTable findingsTable = new JTable(findingsModel) {
        @Override public String getToolTipText(java.awt.event.MouseEvent e) {
            int r = rowAtPoint(e.getPoint());
            int c = columnAtPoint(e.getPoint());
            if (r < 0 || c < 0) return null;
            Object v = getValueAt(r, c);
            return v == null ? null : Ui.tip(String.valueOf(v));
        }
    };
    private final JTable identitiesTable = new JTable(identitiesModel) {
        @Override public String getToolTipText(java.awt.event.MouseEvent e) {
            int r = rowAtPoint(e.getPoint());
            int c = columnAtPoint(e.getPoint());
            if (r < 0 || c < 0) return null;
            Object v = getValueAt(r, c);
            return v == null ? null : Ui.tip(String.valueOf(v));
        }
    };
    /** Expiry is time-based, not event-based: re-evaluate banner and table periodically. */
    private final Timer ticker = new Timer(15_000, e -> {
        refreshBanner();
        identitiesTable.repaint();
    });

    private final HttpRequestEditor ownerReq;
    private final HttpResponseEditor ownerResp;
    private final HttpRequestEditor replayReq;
    private final HttpResponseEditor replayResp;

    /** Plain text on purpose: Burp does not render HTML in Swing components (see {@link Ui}). */
    private final Ui.TextBlock statusBanner = new Ui.TextBlock(true);
    private final JTextArea explanationArea = new JTextArea(2, 80);
    private final JButton publicButton = new JButton();
    private final JButton policyButton = new JButton();
    private final JButton projectsButton = new JButton();
    private boolean findingsLimitLogged;
    /** Rows in the findings list, readable from the replay threads (the model itself belongs to the EDT). */
    private volatile int findingCount;

    public SupaAuthzTab(MontoyaApi api, IdentityStore identities,
                        SupabaseDetector detector, Projects projects, AuthzEngine engine,
                        PublicResources publicResources, AccessPolicy policy, CoverageTracker coverage) {
        this.api = api;
        this.identities = identities;
        this.detector = detector;
        this.projects = projects;
        projects.addListener(() -> SwingUtilities.invokeLater(this::projectsChanged));
        this.engine = engine;
        engine.recordedFindings = () -> findingCount;
        this.publicResources = publicResources;
        this.policy = policy;
        this.view = new FindingView(publicResources, policy, identities::get);
        this.coverage = coverage;
        this.coveragePanel = new CoveragePanel(identities, engine, coverage,
                () -> new ArrayList<>(findingsModel.rows), view::verdict, publicResources::isPublic,
                this::showFindingsFor);
        publicResources.addListener(() -> SwingUtilities.invokeLater(this::publicResourcesChanged));
        policy.addListener(() -> SwingUtilities.invokeLater(this::policyChanged));

        ownerReq = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        ownerResp = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        replayReq = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        replayResp = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        build();
    }

    public Component component() {
        return root;
    }

    // ---- layout ---------------------------------------------------------

    private void build() {
        JSplitPane topBottom = new JSplitPane(JSplitPane.VERTICAL_SPLIT, buildTop(), buildBottom());
        topBottom.setResizeWeight(0.45);
        root.add(topBottom, BorderLayout.CENTER);

        statusBanner.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        root.add(statusBanner, BorderLayout.NORTH);
        refreshBanner();
        ticker.start();
    }

    /** Stops the expiry timer (called on unload). */
    public void dispose() {
        ticker.stop();
        coveragePanel.dispose();
    }

    private JComponent buildTop() {
        // WrapLayout: a plain FlowLayout here would cut off the buttons that do not fit on the first row.
        JPanel settings = new JPanel(new WrapLayout(FlowLayout.LEFT));
        settings.add(check("Enabled", engine.settings.enabled, b -> engine.settings.enabled = b));
        settings.add(check("Auto-test (GET/HEAD)", engine.settings.autoTest, b -> engine.settings.autoTest = b));
        settings.add(check("Anon test", engine.settings.anonTest,
                b -> { engine.settings.anonTest = b; coveragePanel.requestRefresh(); }));
        JCheckBox tamper = check("Tamper own queries", engine.settings.tamperTest, b -> engine.settings.tamperTest = b);
        tamper.setToolTipText(Ui.tip("Send each table read again as the same user without the app's filters and with select=*, "
                + "to see whether RLS or only the app's query limits what comes back. Reads only, once per endpoint pattern."));
        settings.add(tamper);
        JCheckBox refresh = check("Auto-refresh expired tokens",
                engine.settings.autoRefresh, b -> { engine.settings.autoRefresh = b; refreshBanner(); });
        refresh.setToolTipText(Ui.tip("Before a replay, an identity whose access token expires within 30s is refreshed with "
                + "its captured refresh token (POST /auth/v1/token?grant_type=refresh_token), like supabase-js does.\n"
                + "Supabase rotates refresh tokens. When that user's browser later refreshes with the token SupaAuthz "
                + "already spent, SupaAuthz swaps in the current one (Proxy traffic only) so the session is not revoked.\n"
                + "If that browser does not go through Burp, it may be logged out after SupaAuthz refreshed twice.\n"
                + "Off: replays as identities with an expired token are skipped (SKIPPED)."));
        settings.add(refresh);
        JCheckBox rpc = check("Auto-test RPC calls (POST)",
                engine.settings.autoTestRpc, b -> engine.settings.autoTestRpc = b);
        rpc.setForeground(new Color(0xB0, 0x60, 0x00));
        rpc.setToolTipText(Ui.tip("WARNING: RPCs are Postgres functions and can have side effects "
                + "(insert, update, delete, send mail, call webhooks).\n"
                + "With this on, every /rest/v1/rpc/* POST you make is replayed as every other identity and as anon.\n"
                + "Only enable it if you know the functions are read-only, or on a test environment."));
        settings.add(rpc);
        JCheckBox mut = check("Auto-test mutations (DANGER: writes data)",
                engine.settings.testMutations, b -> engine.settings.testMutations = b);
        mut.setForeground(new Color(0xB0, 0x00, 0x00));
        settings.add(mut);

        JCheckBox scope = check("Only in Burp scope", engine.settings.scopeOnly, b -> engine.settings.scopeOnly = b);
        scope.setToolTipText(Ui.tip("Ignore every request that is not in Burp's target scope, also on active projects.\n"
                + "Off: SupaAuthz acts on the active projects (see Projects…), whatever the target scope says."));
        settings.add(scope);

        projectsButton.setToolTipText(Ui.tip("Supabase projects seen in your traffic. Only active ones are learned from, replayed against "
                + "or refreshed against; the rest is ignored, so another site built on Supabase is never tested by accident.\n"
                + "A project becomes active by itself when it is in Burp's target scope, when you added its host by hand, "
                + "or when it is the first one a logged-in user is seen on. Tick others here; once you have chosen "
                + "by hand, a login alone no longer activates anything."));
        projectsButton.addActionListener(e -> showProjectsDialog());
        updateProjectsButton();
        settings.add(projectsButton);

        JButton addHost = new JButton("Add self-hosted host…");
        addHost.addActionListener(e -> {
            String h = JOptionPane.showInputDialog(root,
                    "Supabase host, host:port or URL (e.g. db.example.com or 127.0.0.1:54321):");
            if (h == null || h.isBlank()) return;
            String host = Projects.parseHostInput(h);
            if (host.isEmpty()) return;
            // Typing a host in is a deliberate choice: the project becomes active on its
            // first request (under its real host and port), like one in Burp's scope.
            detector.extraHosts.add(host);
            projects.touch(); // saves the host list
        });
        settings.add(addHost);

        JButton reset = new JButton("Reset tested-cache");
        reset.addActionListener(e -> engine.clearSignatures());
        settings.add(reset);

        JButton clear = new JButton("Clear findings");
        clear.setToolTipText("Clears the findings and the traffic recorded for the Coverage tab.");
        clear.addActionListener(e -> {
            findingsModel.clear();
            findingsLimitLogged = false;
            coverage.clear();
            clearFindingsFilter();
            updatePublicButton();
        });
        settings.add(clear);

        publicButton.setToolTipText(Ui.tip("Resources marked as intended public (reference tables, public buckets, read-only RPCs).\n"
                + "Their CRITICAL/VULNERABLE read findings show as INFO and new ones are hidden.\n"
                + "Mark one by right-clicking a finding, or a request in Proxy history / Repeater."));
        publicButton.addActionListener(e -> showPublicResourcesDialog());
        updatePublicButton();
        settings.add(publicButton);

        policyButton.setToolTipText(Ui.tip("Org and role rules for multi-org apps: role ranking within an org, global roles, "
                + "and an optional JWT claim path for the org. A VULNERABLE replay the rules allow shows as EXPECTED; "
                + "the rest is labelled (cross-tenant, privilege escalation, same-org peer).\n"
                + "Set orgs and Global per identity in the identities table; mark tables shared within org "
                + "by right-clicking a finding."));
        policyButton.addActionListener(e -> showPolicyDialog());
        updatePolicyButton();
        settings.add(policyButton);

        // Identities table with editable label + active checkbox.
        JScrollPane idScroll = new JScrollPane(identitiesTable);
        idScroll.setBorder(BorderFactory.createTitledBorder("Discovered identities (auto-populated from traffic)"));
        idScroll.setPreferredSize(new Dimension(100, 130));

        installIdentitiesPopup();

        JScrollPane fScroll = new JScrollPane(findingsTable);
        fScroll.setBorder(BorderFactory.createTitledBorder("Findings"));
        findingsTable.getSelectionModel().addListSelectionListener(e -> showSelected());
        TableRowSorter<FindingsModel> sorter = new TableRowSorter<>(findingsModel);
        // Leaks that arrived while their resource was already marked public are hidden.
        sorter.setRowFilter(new RowFilter<FindingsModel, Integer>() {
            @Override public boolean include(Entry<? extends FindingsModel, ? extends Integer> entry) {
                Finding f = findingsModel.rows.get(entry.getIdentifier());
                return !(f.hiddenAsPublic && publicResources.downgraded(f)) && matchesFilter(f);
            }
        });
        findingsTable.setRowSorter(sorter);
        installFindingsPopup();

        JPanel top = new JPanel(new BorderLayout());
        top.add(settings, BorderLayout.NORTH);
        JButton clearFilter = new JButton("Show all findings");
        clearFilter.addActionListener(e -> clearFindingsFilter());
        filterBar.add(filterLabel);
        filterBar.add(clearFilter);
        filterBar.setVisible(false);
        JPanel findingsPanel = new JPanel(new BorderLayout());
        findingsPanel.add(filterBar, BorderLayout.NORTH);
        findingsPanel.add(fScroll, BorderLayout.CENTER);
        resultsTabs.addTab("Findings", findingsPanel);
        resultsTabs.addTab("Coverage", coveragePanel.component());

        JSplitPane idFindings = new JSplitPane(JSplitPane.VERTICAL_SPLIT, idScroll, resultsTabs);
        idFindings.setResizeWeight(0.3);
        top.add(idFindings, BorderLayout.CENTER);
        return top;
    }

    private JComponent buildBottom() {
        JTabbedPane owner = new JTabbedPane();
        owner.addTab("Request", ownerReq.uiComponent());
        owner.addTab("Response", ownerResp.uiComponent());
        JPanel ownerPanel = titled("Owner (original session)", owner);

        JTabbedPane replay = new JTabbedPane();
        replay.addTab("Request", replayReq.uiComponent());
        replay.addTab("Response", replayResp.uiComponent());
        JPanel replayPanel = titled("Replay (other identity / anon)", replay);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, ownerPanel, replayPanel);
        split.setResizeWeight(0.5);

        explanationArea.setEditable(false);
        explanationArea.setLineWrap(true);
        explanationArea.setWrapStyleWord(true);
        explanationArea.setText("Select a finding to see who was compared and what happened.");
        JScrollPane expScroll = new JScrollPane(explanationArea);
        expScroll.setBorder(BorderFactory.createTitledBorder("Explanation (selected finding)"));

        JPanel bottom = new JPanel(new BorderLayout());
        bottom.add(expScroll, BorderLayout.NORTH);
        bottom.add(split, BorderLayout.CENTER);
        return bottom;
    }

    private static JPanel titled(String title, Component c) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(c, BorderLayout.CENTER);
        return p;
    }

    private JCheckBox check(String label, boolean initial, java.util.function.Consumer<Boolean> sink) {
        JCheckBox cb = new JCheckBox(label, initial);
        cb.addActionListener(e -> sink.accept(cb.isSelected()));
        return cb;
    }

    // ---- data flow ------------------------------------------------------

    public void addFinding(Finding f) {
        SwingUtilities.invokeLater(() -> {
            if (findingsModel.rows.size() < engine.settings.maxFindings) {
                // Future leaks on a resource marked public are suppressed (kept hidden, so unmarking restores them).
                if (publicResources.downgraded(f)) f.hiddenAsPublic = true;
                findingsModel.add(f);
                if (f.hiddenAsPublic) updatePublicButton();
                coveragePanel.requestRefresh();
            } else if (!findingsLimitLogged) {
                findingsLimitLogged = true;
                api.logging().logToOutput("SupaAuthz: the findings limit (" + engine.settings.maxFindings
                        + ") is reached. Replays are still sent, but their results are no longer recorded. "
                        + "Use Clear findings to start counting again.");
            }
        });
    }

    // ---- findings filter (from the Coverage tab) --------------------------

    private boolean matchesFilter(Finding f) {
        if (filterResource == null) return true;
        if (!filterResource.equals(f.coverageResource)) return false;
        if (filterPattern != null && !filterPattern.equals(f.pattern)) return false;
        return filterColumn == null || filterColumn.equals(f.replayKey());
    }

    /** Shows only the findings behind one coverage row (and column), and switches to Findings. */
    private void showFindingsFor(String resource, String pattern, String columnKey, String description) {
        filterResource = resource;
        filterPattern = pattern;
        filterColumn = columnKey;
        filterLabel.setText("Filtered: " + description);
        filterBar.setVisible(true);
        findingsModel.fireTableDataChanged();
        resultsTabs.setSelectedIndex(0);
    }

    private void clearFindingsFilter() {
        filterResource = filterPattern = filterColumn = null;
        filterBar.setVisible(false);
        findingsModel.fireTableDataChanged();
    }

    // ---- intended public ------------------------------------------------

    private void publicResourcesChanged() {
        refreshFindings();
        updatePublicButton();
        coveragePanel.requestRefresh();
    }

    private void updatePublicButton() {
        int hidden = 0;
        for (Finding f : findingsModel.rows) if (f.hiddenAsPublic && publicResources.downgraded(f)) hidden++;
        publicButton.setText("Public resources (" + publicResources.size() + ")"
                + (hidden > 0 ? ", " + hidden + " suppressed" : "") + "…");
    }

    /** Resource key of a finding: its own (reads/RPC), else derived from the owner request so writes can mark the table too. */
    private String resourceOf(Finding f) {
        if (f.resource != null) return f.resource;
        if (f.ownerRR != null && f.ownerRR.request() != null) return detector.resourceKey(f.ownerRR.request());
        return null;
    }

    private void installFindingsPopup() {
        findingsTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) { maybeShow(e); }
            @Override public void mouseReleased(java.awt.event.MouseEvent e) { maybeShow(e); }

            private void maybeShow(java.awt.event.MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int row = findingsTable.rowAtPoint(e.getPoint());
                if (row >= 0 && !findingsTable.isRowSelected(row)) findingsTable.setRowSelectionInterval(row, row);
                Set<String> keys = new LinkedHashSet<>();
                for (int viewRow : findingsTable.getSelectedRows()) {
                    String k = resourceOf(findingsModel.rows.get(findingsTable.convertRowIndexToModel(viewRow)));
                    if (k != null) keys.add(k);
                }
                JPopupMenu menu = new JPopupMenu();
                if (keys.isEmpty()) {
                    JMenuItem none = new JMenuItem("No table, RPC or bucket to mark for this row");
                    none.setEnabled(false);
                    menu.add(none);
                }
                for (JMenuItem item : publicMenuItems(keys, publicResources, "")) menu.add(item);
                if (!keys.isEmpty()) menu.addSeparator();
                for (JMenuItem item : orgSharedMenuItems(keys, policy, "")) menu.add(item);
                menu.show(findingsTable, e.getX(), e.getY());
            }
        });
    }

    /** Mark / unmark items for these resource keys; shared with the Burp context menu. */
    static List<JMenuItem> publicMenuItems(Set<String> keys, PublicResources pub, String prefix) {
        List<JMenuItem> items = new ArrayList<>();
        for (String k : keys) {
            String name = PublicResources.display(k);
            boolean marked = pub.isPublic(k);
            JMenuItem item = new JMenuItem(prefix + (marked ? "Unmark " + name + " as intended public"
                                                            : "Mark " + name + " as intended public"));
            item.addActionListener(ev -> { if (marked) pub.unmark(k); else pub.mark(k); });
            items.add(item);
        }
        return items;
    }

    private void showPublicResourcesDialog() {
        List<String> keys = publicResources.all();
        if (keys.isEmpty()) {
            JOptionPane.showMessageDialog(root, "No resources are marked as intended public.\n"
                    + "Right-click a finding (or a request in Proxy history / Repeater) to mark its table, RPC or bucket.",
                    "Intended public resources", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        DefaultListModel<String> lm = new DefaultListModel<>();
        for (String k : keys) {
            int downgraded = 0, hidden = 0;
            for (Finding f : findingsModel.rows) {
                if (!k.equals(f.resource) || !publicResources.downgraded(f)) continue;
                if (f.hiddenAsPublic) hidden++; else downgraded++;
            }
            lm.addElement(PublicResources.display(k) + "   (" + downgraded + " shown as INFO, " + hidden + " suppressed)");
        }
        JList<String> list = new JList<>(lm);
        list.setVisibleRowCount(Math.min(12, keys.size()));
        int choice = JOptionPane.showOptionDialog(root, new JScrollPane(list), "Intended public resources",
                JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null,
                new Object[]{"Unmark selected", "Close"}, "Close");
        if (choice == 0) {
            for (int i : list.getSelectedIndices()) publicResources.unmark(keys.get(i));
        }
    }

    public void identitiesChanged() {
        SwingUtilities.invokeLater(() -> {
            identitiesModel.reload(identities.all());
            refreshBanner();
            coveragePanel.requestRefresh();
        });
    }

    private void refreshBanner() {
        List<String> lines = new ArrayList<>();
        // null = no warning: the banner is see-through and follows the theme's label colour.
        Color bg = null;
        Color fg = null;

        if (identities.serviceRoleSeen) {
            bg = new Color(0xB0, 0x00, 0x00);
            fg = Color.WHITE;
            String kind = identities.privilegedKeyKind != null ? identities.privilegedKeyKind : "service_role / sb_secret_ key";
            lines.add("CRITICAL: a privileged key (" + kind + ") was seen in client traffic. "
                    + "service_role JWTs and sb_secret_ keys bypass RLS entirely. Investigate immediately.");
        } else {
            // Only identities of projects that are acted on: the others are never replayed.
            int ids = 0;
            for (Identity i : identities.active()) if (projects.isActive(i.host)) ids++;
            lines.add("Active identities: " + ids
                    + (ids < 2 ? "  — log in as a second user to enable cross-identity testing."
                               : "  — browsing as each user now auto-tests reads."));
        }

        // Which project(s) are acted on, so a wrong pick is visible straight away.
        List<String> activeHosts = projects.active();
        int ignored = projects.ignored().size();
        if (activeHosts.isEmpty()) {
            lines.add("No active project yet: log in to the target app through Burp"
                    + (ignored > 0 ? ", or tick one of the " + ignored + " Supabase host(s) seen so far under Projects…" : "."));
        } else {
            List<String> parts = new ArrayList<>();
            for (String h : activeHosts) {
                parts.add(h + (identities.anonKey(h) == null ? " (anon key not yet seen)"
                        : identities.anonKeyIsJwt(h) ? " (anon key: legacy JWT)" : " (anon key: sb_publishable_)"));
            }
            lines.add("Testing: " + String.join(", ", parts)
                    + (ignored > 0 ? "   — " + ignored + " other Supabase host(s) seen and ignored, see Projects…" : ""));
        }

        // Active identities whose token is expired or was rejected.
        List<String> skipped = new ArrayList<>();
        List<String> willRefresh = new ArrayList<>();
        for (Identity id : identities.activeWithUnusableToken(TokenRefresher.EXPIRY_MARGIN_SECONDS)) {
            if (!projects.isActive(id.host)) continue;
            String state = id.currentTokenRejected() ? "rejected " + Identity.clock(id.rejectedAt)
                                                     : "expired " + id.expiryClock();
            if (engine.settings.autoRefresh && id.canRefresh()) {
                willRefresh.add(id.label + " (" + state + ")");
            } else {
                String why = !engine.settings.autoRefresh ? "auto-refresh off"
                        : id.refreshToken == null ? "no refresh token seen"
                        : id.refreshProblem;
                skipped.add(id.label + " (" + state + ", " + why + ")");
            }
        }
        if (!skipped.isEmpty()) {
            if (!identities.serviceRoleSeen) {
                bg = new Color(0xFF, 0xE0, 0x99);
                fg = Color.BLACK;
            }
            lines.add("TOKEN EXPIRED: replays as " + String.join(", ", skipped)
                    + " are skipped until a fresh token is seen. Use the app as that user, then retest.");
        }
        if (!willRefresh.isEmpty()) {
            lines.add("Token expired, will be refreshed before the next replay: " + String.join(", ", willRefresh) + ".");
        }

        statusBanner.setOpaque(bg != null);
        statusBanner.setBackground(bg != null ? bg : root.getBackground());
        Color labelColor = UIManager.getColor("Label.foreground");
        statusBanner.setForeground(fg != null ? fg : labelColor != null ? labelColor : root.getForeground());
        statusBanner.setText(String.join("\n", lines));
    }

    private void showSelected() {
        int viewRow = findingsTable.getSelectedRow();
        if (viewRow < 0) return;
        int modelRow = findingsTable.convertRowIndexToModel(viewRow);
        Finding f = findingsModel.rows.get(modelRow);
        explanationArea.setText("[" + view.verdict(f) + "] " + view.comparison(f) + ": "
                + view.explanation(f));
        explanationArea.setCaretPosition(0);
        if (f.ownerRR != null) {
            if (f.ownerRR.request() != null) ownerReq.setRequest(f.ownerRR.request());
            if (f.ownerRR.response() != null) ownerResp.setResponse(f.ownerRR.response());
        }
        if (f.replayRR != null) {
            if (f.replayRR.request() != null) replayReq.setRequest(f.replayRR.request());
            if (f.replayRR.response() != null) {
                replayResp.setResponse(f.replayRR.response());
            } else {
                // SKIPPED: nothing was sent, so do not leave the previous row's response on screen.
                try { replayResp.setResponse(HttpResponse.httpResponse()); } catch (RuntimeException ignored) { }
            }
        }
    }

    // ---- projects ------------------------------------------------------

    private void projectsChanged() {
        updateProjectsButton();
        refreshBanner();
        coveragePanel.requestRefresh();
    }

    private void updateProjectsButton() {
        int active = projects.active().size();
        int ignored = projects.ignored().size();
        projectsButton.setText("Projects (" + active + " active" + (ignored > 0 ? ", " + ignored + " ignored" : "") + ")…");
    }

    private void showProjectsDialog() {
        List<String> hosts = projects.all();
        if (hosts.isEmpty()) {
            JOptionPane.showMessageDialog(root, "No Supabase host has been seen yet.\n"
                    + "Proxy the target app through Burp and log in.", "Projects", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        JComponent intro = Ui.note("Only ticked projects are learned from, replayed against and refreshed against.\n"
                + "Leave anything that is not part of the engagement unticked.\n");
        intro.setAlignmentX(Component.LEFT_ALIGNMENT);
        p.add(intro);
        List<JCheckBox> boxes = new ArrayList<>();
        for (String h : hosts) {
            JCheckBox cb = new JCheckBox(h, projects.isActive(h));
            boxes.add(cb);
            p.add(cb);
        }
        int r = JOptionPane.showConfirmDialog(root, new JScrollPane(p), "Projects", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (r != JOptionPane.OK_OPTION) return;
        for (int i = 0; i < hosts.size(); i++) {
            boolean want = boxes.get(i).isSelected();
            if (want != projects.isActive(hosts.get(i))) projects.setActive(hosts.get(i), want);
        }
    }

    // ---- identities popup ------------------------------------------------

    /** Right-click an identity to forget it (a stale or mistaken one); it returns if its session is seen again. */
    private void installIdentitiesPopup() {
        identitiesTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) { maybeShow(e); }
            @Override public void mouseReleased(java.awt.event.MouseEvent e) { maybeShow(e); }

            private void maybeShow(java.awt.event.MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int row = identitiesTable.rowAtPoint(e.getPoint());
                if (row < 0) return;
                if (!identitiesTable.isRowSelected(row)) identitiesTable.setRowSelectionInterval(row, row);
                List<Identity> selected = new ArrayList<>();
                for (int viewRow : identitiesTable.getSelectedRows()) {
                    selected.add(identitiesModel.rows.get(identitiesTable.convertRowIndexToModel(viewRow)));
                }
                JPopupMenu menu = new JPopupMenu();
                JMenuItem remove = new JMenuItem(selected.size() == 1
                        ? "Remove " + selected.get(0).label : "Remove " + selected.size() + " identities");
                remove.setToolTipText("Forgets the identity and its tokens. It is discovered again when its session is seen again.");
                remove.addActionListener(ev -> {
                    for (Identity id : selected) identities.remove(id.sub);
                    identitiesChanged();
                });
                menu.add(remove);
                menu.show(identitiesTable, e.getX(), e.getY());
            }
        });
    }

    // ---- org / role rules ------------------------------------------------

    private static final String CLAIM_SUFFIX = " (claim)";

    /** Manual org, or the claim value marked "(claim)", or empty. */
    private String orgCell(Identity id) {
        String m = policy.manualOrg(id);
        if (m != null) return m;
        String c = policy.claimOrg(id);
        return c == null ? "" : c + CLAIM_SUFFIX;
    }

    /** Re-evaluates every row and keeps the selection, so the detail pane shows the new verdict. */
    private void refreshFindings() {
        int n = findingsModel.rows.size();
        if (n > 0) findingsModel.fireTableRowsUpdated(0, n - 1);
        showSelected();
    }

    private void policyChanged() {
        refreshFindings();
        identitiesTable.repaint();
        updatePolicyButton();
        coveragePanel.requestRefresh();
    }

    private void updatePolicyButton() {
        String r = policy.rankingText();
        policyButton.setText("Org & roles" + (r.isEmpty() ? "" : " (" + r + ")") + "…");
    }

    private void showPolicyDialog() {
        JTextField ranking = new JTextField(policy.rankingText(), 30);
        JTextField globals = new JTextField(policy.globalRolesText(), 30);
        String path = policy.orgClaimPath();
        JTextField claim = new JTextField(path == null ? "" : path, 30);

        DefaultListModel<String> sharedModel = new DefaultListModel<>();
        List<String> shared = policy.orgSharedResources();
        for (String k : shared) sharedModel.addElement(PublicResources.display(k));
        JList<String> sharedList = new JList<>(sharedModel);
        sharedList.setVisibleRowCount(5);

        JPanel p = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.anchor = GridBagConstraints.WEST;
        g.insets = new Insets(3, 3, 3, 3);
        g.fill = GridBagConstraints.HORIZONTAL;
        int y = 0;
        y = row(p, g, y, "Role ranking within an org (low < high):", ranking,
                "e.g. employee < manager < admin. Roles as shown in the identities table (case-insensitive).");
        y = row(p, g, y, "Global roles (comma separated):", globals,
                "e.g. global_admin, superadmin. Identities with these roles may access everything.");
        y = row(p, g, y, "Org from JWT claim path (optional):", claim,
                "e.g. app_metadata.org_id or org_ids. Most Lovable apps keep membership in a table: type orgs by hand then.");
        g.gridx = 0; g.gridy = y++; g.gridwidth = 2;
        p.add(new JLabel("Shared within org (peers may read each other's rows; select to remove):"), g);
        g.gridy = y++;
        p.add(new JScrollPane(sharedList), g);
        g.gridy = y;
        JLabel orgNote = new JLabel("Identities without any org count as one tenant. Several orgs: comma separated.");
        orgNote.setFont(orgNote.getFont().deriveFont(Font.ITALIC));
        p.add(orgNote, g);

        int r = JOptionPane.showConfirmDialog(root, p, "Org & roles", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (r != JOptionPane.OK_OPTION) return;
        policy.setRanking(ranking.getText());
        policy.setGlobalRoles(globals.getText());
        policy.setOrgClaimPath(claim.getText());
        for (int i : sharedList.getSelectedIndices()) policy.unmarkOrgShared(shared.get(i));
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

    /** Mark / unmark "shared within org" items; shared with the Burp context menu. */
    static List<JMenuItem> orgSharedMenuItems(Set<String> keys, AccessPolicy policy, String prefix) {
        List<JMenuItem> items = new ArrayList<>();
        for (String k : keys) {
            String name = PublicResources.display(k);
            boolean marked = policy.isOrgShared(k);
            JMenuItem item = new JMenuItem(prefix + (marked ? "Unmark " + name + " as shared within org"
                                                            : "Mark " + name + " as shared within org"));
            item.addActionListener(ev -> { if (marked) policy.unmarkOrgShared(k); else policy.markOrgShared(k); });
            items.add(item);
        }
        return items;
    }

    // ---- identity cells -------------------------------------------------

    /** "15:02 (in 34m)", "15:02 (EXPIRED)", "15:02 (REJECTED: 401: JWT expired)". */
    static String expiryCell(Identity id) {
        if (id.accessToken == null) return "";
        if (id.expEpochSeconds <= 0) return "no exp";
        String at = id.expiryClock();
        if (id.currentTokenRejected()) return at + " (REJECTED: " + id.rejectedReason + ")";
        long secs = id.expEpochSeconds - System.currentTimeMillis() / 1000L;
        if (secs <= 0) return at + " (EXPIRED)";
        long m = secs / 60;
        String in = m < 1 ? "<1m" : m < 60 ? m + "m" : (m / 60) + "h" + (m % 60) + "m";
        return at + " (in " + in + (secs <= TokenRefresher.EXPIRY_MARGIN_SECONDS ? ", refresh due" : "") + ")";
    }

    /** "14:02, 3x, auth response". */
    static String lastUpdateCell(Identity id) {
        if (id.tokenUpdates == 0) return "";
        return Identity.clock(id.tokenUpdatedAt) + ", " + id.tokenUpdates + "x, " + id.tokenSource;
    }

    /** State of the captured refresh token. */
    static String refreshCell(Identity id) {
        String s;
        if (id.refreshToken == null) s = "none seen";
        else if (id.refreshProblem != null) s = "unusable: " + id.refreshProblem;
        else if (id.lastRefreshError != null) s = "last attempt failed " + Identity.clock(id.lastRefreshFailedAt) + ": " + id.lastRefreshError;
        else s = "available (" + id.refreshTokenSource + " " + Identity.clock(id.refreshTokenSeenAt) + ")";
        if (id.extensionRefreshes > 0) {
            s += "; SupaAuthz refreshed " + id.extensionRefreshes + "x, last " + Identity.clock(id.lastExtensionRefreshAt);
        }
        return s;
    }

    // ---- table models ---------------------------------------------------

    private final class FindingsModel extends AbstractTableModel {
        private final String[] cols = {"Time", "Verdict", "Comparison", "Roles", "Method", "Endpoint",
                "Owner", "Replayed as", "St(own)", "St(replay)", "Len(own)", "Len(replay)", "Explanation"};
        final List<Finding> rows = new ArrayList<>();

        void add(Finding f) {
            rows.add(f);
            findingCount = rows.size();
            fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
        }
        void clear() {
            int n = rows.size();
            rows.clear();
            findingCount = 0;
            if (n > 0) fireTableRowsDeleted(0, n - 1);
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) {
            return (c >= 8 && c <= 11) ? Integer.class : c == 1 ? Verdict.class : String.class;
        }

        @Override public Object getValueAt(int r, int c) {
            Finding f = rows.get(r);
            switch (c) {
                case 0: return f.time;
                case 1: return view.verdict(f);
                case 2: return view.comparison(f);
                case 3: return f.roles;
                case 4: return f.method;
                case 5: return f.endpoint;
                case 6: return f.owner;
                case 7: return f.replayedAs;
                case 8: return f.ownerStatus;
                case 9: return f.replayStatus;
                case 10: return f.ownerLen;
                case 11: return f.replayLen;
                case 12: return view.explanation(f);
                default: return "";
            }
        }
    }

    private final class IdentitiesModel extends AbstractTableModel {
        private final String[] cols = {"Active", "Label", "Email / name", "Role (editable)", "Role source",
                "Org (editable)", "Global", "Postgres role", "Expires", "Last token update", "Refresh token", "Project"};
        private List<Identity> rows = new ArrayList<>();

        void reload(List<Identity> list) {
            this.rows = list;
            fireTableDataChanged();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 || c == 6 ? Boolean.class : String.class; }
        @Override public boolean isCellEditable(int r, int c) {
            // Global is not editable when it comes from a global role (change the role or the global roles list).
            return c == 0 || c == 1 || c == 3 || c == 5 || (c == 6 && !policy.isGlobalByRole(rows.get(r)));
        }

        @Override public Object getValueAt(int r, int c) {
            Identity id = rows.get(r);
            switch (c) {
                case 0: return id.active;
                case 1: return id.label;
                case 2: return id.email != null && id.name != null ? id.email + " (" + id.name + ")" : id.contact();
                case 3: return id.effectiveRole();
                case 4: {
                    String src = id.effectiveRoleSource();
                    return "user_metadata".equals(src) ? "user_metadata (user-editable!)" : src;
                }
                case 5: return orgCell(id);
                case 6: return policy.isGlobal(id);
                case 7: return id.role == null ? "" : id.role;
                case 8: return expiryCell(id);
                case 9: return lastUpdateCell(id);
                case 10: return refreshCell(id);
                case 11: return id.host == null ? "" : id.host;
                default: return "";
            }
        }

        @Override public void setValueAt(Object v, int r, int c) {
            Identity id = rows.get(r);
            if (c == 0) id.active = (Boolean) v;
            else if (c == 1) id.label = String.valueOf(v);
            else if (c == 3) {
                // Typing the detected role (or nothing) clears the override.
                String s = v == null ? "" : String.valueOf(v).trim();
                id.roleOverride = s.isEmpty() || s.equals(id.appRole) ? null : s;
            } else if (c == 5) {
                String s = v == null ? "" : String.valueOf(v).trim();
                if (s.endsWith(CLAIM_SUFFIX)) s = s.substring(0, s.length() - CLAIM_SUFFIX.length()).trim();
                // Typing the claim value (or nothing) clears the manual org.
                policy.setOrg(id.sub, s.isEmpty() || s.equals(policy.claimOrg(id)) ? null : s);
            } else if (c == 6) {
                policy.setGlobal(id.sub, Boolean.TRUE.equals(v));
            }
            fireTableRowsUpdated(r, r);
            findingsTable.repaint(); // role edits change org/role decisions
            coveragePanel.requestRefresh(); // active flag, label and role change columns and gaps
        }
    }
}
