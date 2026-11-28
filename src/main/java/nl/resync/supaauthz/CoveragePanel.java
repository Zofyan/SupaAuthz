package nl.resync.supaauthz;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * The Coverage tab: resource × identity grid with the worst verdict per cell,
 * and the list of gaps (seen but not tested by some identity) with what to do.
 * Double-click a cell or a gap to see the findings behind it.
 */
final class CoveragePanel {

    /** Opens the Findings tab filtered to one row (and optionally one column). */
    interface Opener {
        void open(String resource, String pattern, String columnKey, String description);
    }

    private final IdentityStore identities;
    private final AuthzEngine engine;
    private final CoverageTracker tracker;
    private final Supplier<List<Finding>> findings;
    private final Function<Finding, Verdict> verdictFn;
    private final Predicate<String> isPublic;
    private final Opener opener;

    private final JPanel root = new JPanel(new BorderLayout());
    private final JComboBox<String> groupBy = new JComboBox<>(new String[]{
            "Group by resource (table, RPC, bucket)", "Group by endpoint pattern"});
    private final JComboBox<Choice> whoFilter = new JComboBox<>();
    private final JCheckBox highOnly = new JCheckBox("High priority only");
    private final JButton replayButton = new JButton("Replay reads for gaps");
    private final JLabel summary = new JLabel(" ");

    private final MatrixModel matrixModel = new MatrixModel();
    private final GapsModel gapsModel = new GapsModel();
    private final JTable matrix = new JTable(matrixModel) {
        @Override public String getToolTipText(MouseEvent e) {
            int r = rowAtPoint(e.getPoint());
            int c = columnAtPoint(e.getPoint());
            if (r < 0 || c < 0) return null;
            return tip(matrixModel.tooltip(convertRowIndexToModel(r), convertColumnIndexToModel(c)));
        }
    };
    private final JTable gapsTable = new JTable(gapsModel) {
        @Override public String getToolTipText(MouseEvent e) {
            int r = rowAtPoint(e.getPoint());
            if (r < 0) return null;
            Coverage.Gap g = gapsModel.rows.get(convertRowIndexToModel(r));
            return tip(g.kind + " " + g.who + ": " + g.detail + "\nNext step: " + g.nextStep
                    + "\n(Double-click to show the findings for this row.)");
        }
    };

    /** At most one rebuild per 500 ms, also under continuous traffic (a restarting timer would never fire). */
    private final Timer debounce = new Timer(500, e -> rebuildIfShowing());
    private boolean dirty;
    private Coverage.Result last;
    private String structureSignature = "";

    CoveragePanel(IdentityStore identities, AuthzEngine engine, CoverageTracker tracker,
                  Supplier<List<Finding>> findings, Function<Finding, Verdict> verdictFn,
                  Predicate<String> isPublic, Opener opener) {
        this.identities = identities;
        this.engine = engine;
        this.tracker = tracker;
        this.findings = findings;
        this.verdictFn = verdictFn;
        this.isPublic = isPublic;
        this.opener = opener;
        debounce.setRepeats(false);
        tracker.addListener(this::requestRefresh);
        build();
    }

    JComponent component() {
        return root;
    }

    /** Coalesced rebuild; safe to call from any thread. */
    void requestRefresh() {
        SwingUtilities.invokeLater(() -> {
            dirty = true;
            if (!debounce.isRunning()) debounce.start();
        });
    }

    /** Skips work while the tab is hidden; the hierarchy listener catches up when it is shown. */
    private void rebuildIfShowing() {
        if (dirty && root.isShowing()) rebuild();
    }

    void dispose() {
        debounce.stop();
    }

    // ---- layout ---------------------------------------------------------

    private void build() {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        groupBy.addActionListener(e -> rebuild());
        bar.add(groupBy);
        bar.add(new JLabel("  Gaps for:"));
        whoFilter.addActionListener(e -> showGaps());
        bar.add(whoFilter);
        highOnly.addActionListener(e -> showGaps());
        highOnly.setToolTipText("<html>Low priority: a role that nobody browsed this resource with (may be expected,<br>"
                + "e.g. admin-only tables for a user), or a resource only loaded without login.</html>");
        bar.add(highOnly);
        replayButton.setToolTipText("<html>Replays the recorded GET/HEAD owner requests behind the listed gaps<br>"
                + "as the identities (and anon) they were never replayed as. Writes and RPC calls are never<br>"
                + "replayed from here: use the right-click action for those.</html>");
        replayButton.addActionListener(e -> replayGaps());
        bar.add(replayButton);

        matrix.setAutoCreateRowSorter(false);
        matrix.setDefaultRenderer(Coverage.Cell.class, new VerdictRenderer());
        matrix.setDefaultRenderer(Verdict.class, new VerdictRenderer());
        matrix.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        matrix.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() != 2) return;
                int r = matrix.rowAtPoint(e.getPoint());
                int c = matrix.columnAtPoint(e.getPoint());
                if (r < 0 || c < 0) return;
                matrixModel.open(matrix.convertRowIndexToModel(r), matrix.convertColumnIndexToModel(c));
            }
        });

        TableRowSorter<GapsModel> gapSorter = new TableRowSorter<>(gapsModel);
        gapsTable.setRowSorter(gapSorter);
        gapsTable.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() != 2) return;
                int r = gapsTable.rowAtPoint(e.getPoint());
                if (r < 0) return;
                Coverage.Gap g = gapsModel.rows.get(gapsTable.convertRowIndexToModel(r));
                opener.open(g.row.resource, g.row.pattern, g.kind == Coverage.GapKind.NOT_BROWSED ? null : g.columnKey,
                        rowName(g.row) + (g.columnKey == null || g.kind == Coverage.GapKind.NOT_BROWSED ? "" : " × " + g.who));
            }
        });
        gapsTable.getColumnModel().getColumn(0).setPreferredWidth(50);
        gapsTable.getColumnModel().getColumn(1).setPreferredWidth(130);
        gapsTable.getColumnModel().getColumn(2).setPreferredWidth(150);
        gapsTable.getColumnModel().getColumn(3).setPreferredWidth(220);
        gapsTable.getColumnModel().getColumn(4).setPreferredWidth(110);
        gapsTable.getColumnModel().getColumn(5).setPreferredWidth(330);
        gapsTable.getColumnModel().getColumn(6).setPreferredWidth(400);

        JScrollPane mScroll = new JScrollPane(matrix);
        mScroll.setBorder(BorderFactory.createTitledBorder(
                "Coverage: worst verdict per resource × replayed-as identity (double-click a cell for its findings)"));
        JScrollPane gScroll = new JScrollPane(gapsTable);
        gScroll.setBorder(BorderFactory.createTitledBorder(
                "Gaps: seen, but not tested by some identity (double-click for findings)"));
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, mScroll, gScroll);
        split.setResizeWeight(0.55);

        summary.setBorder(BorderFactory.createEmptyBorder(2, 8, 2, 8));
        JPanel north = new JPanel(new BorderLayout());
        north.add(bar, BorderLayout.NORTH);
        north.add(summary, BorderLayout.SOUTH);
        root.add(north, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
        root.addHierarchyListener(e -> {
            if ((e.getChangeFlags() & java.awt.event.HierarchyEvent.SHOWING_CHANGED) != 0 && root.isShowing() && dirty) {
                rebuild();
            }
        });
        rebuild();
    }

    // ---- data -----------------------------------------------------------

    private Coverage.GroupBy grouping() {
        return groupBy.getSelectedIndex() == 1 ? Coverage.GroupBy.PATTERN : Coverage.GroupBy.RESOURCE;
    }

    private String anonOffReason() {
        if (!engine.settings.anonTest) return "Anon test is off";
        if (!identities.anyAnonKey()) return "the anon key has not been seen yet";
        return null;
    }

    private void rebuild() {
        dirty = false;
        List<Finding> fs = findings.get();
        last = Coverage.compute(fs, verdictFn, tracker.snapshot(), identities.all(), anonOffReason(), grouping(), isPublic);
        matrixModel.load(last);
        refreshWhoChoices();
        showGaps();

        int high = 0;
        for (Coverage.Gap g : last.gaps) if (g.high) high++;
        List<String> parts = new ArrayList<>();
        parts.add(last.rows.size() + (grouping() == Coverage.GroupBy.PATTERN ? " endpoint patterns, " : " resources, ")
                + last.coveredRows() + " without gaps");
        parts.add(last.gaps.size() + " gaps (" + high + " high)");
        if (last.anonNote != null) parts.add(last.anonNote);
        if (fs.size() >= engine.settings.maxFindings) {
            parts.add("<b>Findings limit (" + engine.settings.maxFindings + ") reached: newer results are not counted</b>");
        }
        if (tracker.overflowed()) parts.add("<b>Traffic log full (" + CoverageTracker.MAX_ENTRIES + " patterns)</b>");
        summary.setText("<html>" + String.join(" &middot; ", parts) + "</html>");
    }

    private static final class Choice {
        final String key;   // null = everyone
        final String label;
        Choice(String key, String label) { this.key = key; this.label = label; }
        @Override public String toString() { return label; }
    }

    private void refreshWhoChoices() {
        Choice sel = (Choice) whoFilter.getSelectedItem();
        String selKey = sel == null ? null : sel.key;
        List<Choice> choices = new ArrayList<>();
        choices.add(new Choice(null, "everyone"));
        for (Coverage.Column c : last.columns) if (c.active) choices.add(new Choice(c.key, c.label));
        // Only rebuild the combo when the set changed, so the popup does not flicker.
        boolean same = choices.size() == whoFilter.getItemCount();
        for (int i = 0; same && i < choices.size(); i++) {
            Choice a = choices.get(i), b = whoFilter.getItemAt(i);
            same = java.util.Objects.equals(a.key, b.key) && a.label.equals(b.label);
        }
        if (same) return;
        ActionListenerMute mute = new ActionListenerMute(whoFilter);
        whoFilter.removeAllItems();
        int idx = 0;
        for (int i = 0; i < choices.size(); i++) {
            whoFilter.addItem(choices.get(i));
            if (java.util.Objects.equals(choices.get(i).key, selKey)) idx = i;
        }
        whoFilter.setSelectedIndex(idx);
        mute.restore();
    }

    private void showGaps() {
        if (last == null) return;
        Choice sel = (Choice) whoFilter.getSelectedItem();
        String key = sel == null ? null : sel.key;
        List<Coverage.Gap> shown = new ArrayList<>();
        for (Coverage.Gap g : last.gaps) {
            if (highOnly.isSelected() && !g.high) continue;
            if (key != null && g.columnKey != null && !key.equals(g.columnKey)) continue;
            shown.add(g);
        }
        gapsModel.load(shown);
        Map<Finding, Set<String>> plan = replayPlan(shown);
        int n = 0;
        for (Set<String> t : plan.values()) n += t.size();
        replayButton.setText("Replay reads for gaps" + (n > 0 ? " (" + n + ")" : ""));
        replayButton.setEnabled(n > 0);
    }

    /** Owner request → targets (subs and/or Coverage.ANON) to replay it as, for the listed gaps. */
    private static Map<Finding, Set<String>> replayPlan(List<Coverage.Gap> gaps) {
        Map<Finding, Set<String>> plan = new LinkedHashMap<>();
        for (Coverage.Gap g : gaps) {
            if (g.columnKey == null || g.replayable.isEmpty()) continue;
            if (g.kind != Coverage.GapKind.NOT_REPLAYED && g.kind != Coverage.GapKind.INCONCLUSIVE) continue;
            for (Finding f : g.replayable) plan.computeIfAbsent(f, k -> new LinkedHashSet<>()).add(g.columnKey);
        }
        return plan;
    }

    private void replayGaps() {
        Map<Finding, Set<String>> plan = replayPlan(gapsModel.rows);
        if (plan.isEmpty()) return;
        int total = 0;
        Set<String> who = new LinkedHashSet<>();
        for (Set<String> t : plan.values()) {
            total += t.size();
            for (String k : t) who.add(Coverage.ANON.equals(k) ? "Anon" : labelOf(k));
        }
        int ok = JOptionPane.showConfirmDialog(root,
                "Send " + total + " replay(s) of " + plan.size() + " recorded GET/HEAD request(s) as:\n  "
                        + String.join(", ", who) + "\n\n"
                        + "Only reads are replayed. The recorded owner response is the baseline, so data that\n"
                        + "changed since then shows up as REVIEW rather than as a leak.",
                "Replay reads for gaps", JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
        if (ok != JOptionPane.OK_OPTION) return;
        for (Map.Entry<Finding, Set<String>> e : plan.entrySet()) {
            Set<String> subs = new LinkedHashSet<>(e.getValue());
            boolean anon = subs.remove(Coverage.ANON);
            engine.replayForCoverage(e.getKey().ownerRR, e.getKey().ownerSub, subs, anon);
        }
    }

    private String labelOf(String sub) {
        Identity i = identities.get(sub);
        return i != null ? i.label : sub;
    }

    private String rowName(Coverage.Row r) {
        String name = resourceName(r.resource);
        return r.pattern == null ? name : r.pattern;
    }

    private String resourceName(String key) {
        String name = key != null && key.startsWith("other:") ? key.substring(6) : PublicResources.display(key);
        return isPublic.test(key) ? name + " [intended public]" : name;
    }

    private static String tip(String s) {
        if (s == null || s.isEmpty()) return null;
        String esc = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br>");
        return "<html><body style='width:450px'>" + esc + "</body></html>";
    }

    /** Silences a combo's action listeners while it is repopulated. */
    private static final class ActionListenerMute {
        private final JComboBox<?> box;
        private final java.awt.event.ActionListener[] saved;
        ActionListenerMute(JComboBox<?> box) {
            this.box = box;
            this.saved = box.getActionListeners();
            for (java.awt.event.ActionListener l : saved) box.removeActionListener(l);
        }
        void restore() {
            for (java.awt.event.ActionListener l : saved) box.addActionListener(l);
        }
    }

    // ---- models ---------------------------------------------------------

    private static final int FIXED = 4; // Resource, Methods/Pattern, Browsed by, Worst

    private final class MatrixModel extends AbstractTableModel {
        List<Coverage.Row> rows = new ArrayList<>();
        List<Coverage.Column> cols = new ArrayList<>();
        boolean byPattern;
        Map<String, Coverage.Column> bySub = new LinkedHashMap<>();

        void load(Coverage.Result r) {
            boolean pat = grouping() == Coverage.GroupBy.PATTERN;
            StringBuilder sig = new StringBuilder(pat ? "P" : "R");
            for (Coverage.Column c : r.columns) sig.append('|').append(c.key).append('=').append(c.label);
            rows = r.rows;
            cols = r.columns;
            byPattern = pat;
            bySub = new LinkedHashMap<>();
            for (Coverage.Column c : cols) bySub.put(c.key, c);
            if (!sig.toString().equals(structureSignature)) {
                structureSignature = sig.toString();
                fireTableStructureChanged();
                TableRowSorter<MatrixModel> sorter = new TableRowSorter<>(this);
                sorter.setComparator(3, Comparator.comparingInt(Coverage::rank));
                matrix.setRowSorter(sorter);
                matrix.getColumnModel().getColumn(0).setPreferredWidth(170);
                matrix.getColumnModel().getColumn(1).setPreferredWidth(byPattern ? 320 : 90);
                matrix.getColumnModel().getColumn(2).setPreferredWidth(150);
                matrix.getColumnModel().getColumn(3).setPreferredWidth(100);
                for (int i = FIXED; i < getColumnCount(); i++) matrix.getColumnModel().getColumn(i).setPreferredWidth(140);
            } else {
                fireTableDataChanged();
            }
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return FIXED + cols.size(); }
        @Override public String getColumnName(int c) {
            switch (c) {
                case 0: return "Resource";
                case 1: return byPattern ? "Endpoint pattern" : "Methods";
                case 2: return "Browsed by";
                case 3: return "Worst";
                default: return cols.get(c - FIXED).label;
            }
        }
        @Override public Class<?> getColumnClass(int c) {
            return c == 3 ? Verdict.class : c >= FIXED ? Coverage.Cell.class : String.class;
        }

        @Override public Object getValueAt(int r, int c) {
            Coverage.Row row = rows.get(r);
            switch (c) {
                case 0: return resourceName(row.resource);
                case 1: return byPattern ? row.pattern
                        : String.join(", ", row.methods) + (row.patterns.size() > 1 ? "  (" + row.patterns.size() + " patterns)" : "");
                case 2: return Coverage.labels(row.browsedBy, bySub);
                case 3: return row.worst;
                default: {
                    Coverage.Cell cell = row.cells.get(cols.get(c - FIXED).key);
                    return cell != null ? cell : new Coverage.Cell();
                }
            }
        }

        String tooltip(int r, int c) {
            Coverage.Row row = rows.get(r);
            if (c == 1 && !byPattern) return String.join("\n", row.patterns);
            if (c < FIXED) return String.valueOf(getValueAt(r, c));
            Coverage.Column col = cols.get(c - FIXED);
            Object v = getValueAt(r, c);
            return rowName(row) + " replayed as " + col.label + ":\n" + ((Coverage.Cell) v).breakdown()
                    + "\n(Double-click to show these findings.)";
        }

        void open(int r, int c) {
            Coverage.Row row = rows.get(r);
            String colKey = c >= FIXED ? cols.get(c - FIXED).key : null;
            String desc = rowName(row) + (colKey == null ? "" : " × " + cols.get(c - FIXED).label);
            opener.open(row.resource, row.pattern, colKey, desc);
        }
    }

    private final class GapsModel extends AbstractTableModel {
        private final String[] names = {"Priority", "Gap", "Resource", "Endpoint", "Identity", "Next step", "Detail"};
        List<Coverage.Gap> rows = new ArrayList<>();

        void load(List<Coverage.Gap> g) {
            rows = g;
            fireTableDataChanged();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return names.length; }
        @Override public String getColumnName(int c) { return names[c]; }

        @Override public Object getValueAt(int r, int c) {
            Coverage.Gap g = rows.get(r);
            switch (c) {
                case 0: return g.high ? "high" : "low";
                case 1: return g.kind.text;
                case 2: return resourceName(g.row.resource);
                case 3: return g.row.examplePatterns();
                case 4: return g.who;
                case 5: return g.nextStep;
                case 6: return g.detail;
                default: return "";
            }
        }
    }

    // ---- rendering ------------------------------------------------------

    static Color background(Verdict v) {
        if (v == null) return null;
        switch (v) {
            case CRITICAL: return new Color(0x8B, 0x00, 0x00);
            case VULNERABLE: return new Color(0xD9, 0x48, 0x48);
            case REVIEW: return new Color(0xF2, 0xA6, 0x3B);
            case ERROR: return new Color(0xB8, 0xA8, 0xD0);
            case SKIPPED: return new Color(0xC8, 0xC8, 0xC8);
            case EXPECTED: return new Color(0xA8, 0xC8, 0xF0);
            case INFO: return new Color(0xCC, 0xDD, 0xF0);
            case SECURE: return new Color(0xA8, 0xD8, 0xA8);
            default: return null;
        }
    }

    private static final Color UNTESTED = new Color(0xFF, 0xF1, 0xB8);
    private static final Color OWNER_ONLY = new Color(0xE6, 0xE6, 0xE6);

    private static final class VerdictRenderer extends DefaultTableCellRenderer {
        @Override public Component getTableCellRendererComponent(JTable t, Object value, boolean selected,
                                                                 boolean focus, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, value, selected, focus, row, col);
            if (selected) return c;
            Verdict v;
            Color bg;
            if (value instanceof Coverage.Cell) {
                Coverage.Cell cell = (Coverage.Cell) value;
                v = cell.worst;
                bg = cell.total == 0 ? (cell.browsed ? OWNER_ONLY : UNTESTED) : background(v);
            } else {
                v = (Verdict) value;
                bg = background(v);
            }
            c.setBackground(bg != null ? bg : t.getBackground());
            c.setForeground(bg == null ? t.getForeground()
                    : (v == Verdict.CRITICAL || v == Verdict.VULNERABLE) && !(value instanceof Coverage.Cell && ((Coverage.Cell) value).total == 0)
                    ? Color.WHITE : Color.BLACK);
            return c;
        }
    }
}
