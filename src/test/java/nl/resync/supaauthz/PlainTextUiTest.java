package nl.resync.supaauthz;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.swing.AbstractButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import javax.swing.border.Border;
import javax.swing.border.TitledBorder;
import javax.swing.text.JTextComponent;
import java.awt.Component;
import java.awt.Container;
import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Burp does not render HTML in Swing components (switched off since 2022.3), so any markup in
 * a label or tooltip is shown to the user as its source. These tests keep the UI plain text.
 */
public class PlainTextUiTest {

    /** Tags and entities that only make sense when Swing renders HTML. */
    private static final Pattern MARKUP = Pattern.compile(
            "(?i)<\\s*/?\\s*(html|body|br|b|i|u|p|small|font|span|div)\\b[^>]*>|&(nbsp|middot|lt|gt|amp|quot|#\\d+);");

    private IdentityStore identities;
    private Projects projects;
    private CoverageTracker coverage;
    private SupaAuthzTab tab;

    @Before
    public void setUp() throws Exception {
        identities = new IdentityStore();
        projects = new Projects();
        coverage = new CoverageTracker();
        SwingUtilities.invokeAndWait(() -> tab = newTab(identities, projects, coverage));
    }

    @After
    public void tearDown() throws Exception {
        SwingUtilities.invokeAndWait(() -> tab.dispose());
    }

    // ---- the built UI -----------------------------------------------------

    @Test
    public void noLabelButtonOrTooltipCarriesMarkup() throws Exception {
        assertPlain("fresh tab");
    }

    @Test
    public void theWarningBannersArePlainTextToo() throws Exception {
        identities.serviceRoleSeen = true;
        identities.privilegedKeyKind = "service_role <JWT> & co";
        tab.identitiesChanged();
        flush();
        String banner = bannerText();
        assertTrue(banner, banner.startsWith("CRITICAL: a privileged key (service_role <JWT> & co)"));
        assertTrue("one line per message", banner.contains("\n"));
        assertPlain("service_role banner");
    }

    @Test
    public void theBannerShowsUntrustedTextAsIs() throws Exception {
        // A value an application controls (here the key kind) must come out unchanged: no entities.
        identities.serviceRoleSeen = true;
        identities.privilegedKeyKind = "<html><b>x</b>";
        tab.identitiesChanged();
        flush();
        assertTrue(bannerText(), bannerText().contains("(<html><b>x</b>)"));
    }

    private String bannerText() throws Exception {
        String[] out = new String[1];
        SwingUtilities.invokeAndWait(() -> {
            for (String s : texts((Container) tab.component())) {
                if (s.startsWith("CRITICAL:") || s.startsWith("Active identities:")) out[0] = s;
            }
        });
        return out[0] == null ? "" : out[0];
    }

    private void assertPlain(String when) throws Exception {
        List<String> bad = new ArrayList<>();
        SwingUtilities.invokeAndWait(() -> {
            for (String s : texts((Container) tab.component())) {
                if (MARKUP.matcher(s).find()) bad.add(s);
            }
        });
        assertTrue(when + ": markup would be shown literally in Burp: " + bad, bad.isEmpty());
    }

    /** Every text the user can see in the tree: labels, buttons, text components, tooltips, border titles. */
    private static List<String> texts(Container root) {
        List<String> out = new ArrayList<>();
        collect(root, out);
        return out;
    }

    private static void collect(Component c, List<String> out) {
        if (c instanceof JLabel) add(out, ((JLabel) c).getText());
        if (c instanceof AbstractButton) add(out, ((AbstractButton) c).getText());
        if (c instanceof JTextComponent) add(out, ((JTextComponent) c).getText());
        if (c instanceof JComponent) {
            JComponent j = (JComponent) c;
            add(out, j.getToolTipText());
            Border b = j.getBorder();
            if (b instanceof TitledBorder) add(out, ((TitledBorder) b).getTitle());
        }
        if (c instanceof Container) {
            for (Component child : ((Container) c).getComponents()) collect(child, out);
        }
    }

    private static void add(List<String> out, String s) {
        if (s != null && !s.isBlank()) out.add(s);
    }

    private static void flush() throws Exception {
        // identitiesChanged() posts to the event thread: wait until that has run.
        SwingUtilities.invokeAndWait(() -> { });
    }

    // ---- the sources (dialogs are only built when opened) -------------------

    @Test
    public void noUiSourceBuildsMarkup() throws IOException {
        Path dir = Paths.get("src", "main", "java", "nl", "resync", "supaauthz");
        assertTrue("run from the project directory: " + dir.toAbsolutePath(), Files.isDirectory(dir));
        List<String> bad = new ArrayList<>();
        List<Path> files;
        try (Stream<Path> s = Files.list(dir)) {
            files = s.filter(p -> p.getFileName().toString().matches("(SupaAuthzTab|CoveragePanel|ContextMenu|PolicySettingsPanel|Ui)\\.java"))
                    .collect(Collectors.toList());
        }
        assertFalse(files.isEmpty());
        Pattern literal = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"");
        for (Path f : files) {
            int n = 0;
            for (String line : Files.readAllLines(f, StandardCharsets.UTF_8)) {
                n++;
                String t = line.strip();
                if (t.startsWith("*") || t.startsWith("/*") || t.startsWith("//")) continue;
                Matcher m = literal.matcher(line);
                while (m.find()) {
                    if (MARKUP.matcher(m.group(1)).find()) bad.add(f.getFileName() + ":" + n + " " + m.group());
                }
            }
        }
        assertTrue("string literals with markup, which Burp shows literally: " + bad, bad.isEmpty());
    }

    // ---- Ui.tip -------------------------------------------------------------

    @Test
    public void aTipIsWrappedAtSpaces() {
        String tip = Ui.tip("one two three four five six", 9);
        assertEquals("one two\nthree\nfour five\nsix", tip);
    }

    @Test
    public void aTipKeepsItsOwnLineBreaks() {
        assertEquals("first line\nsecond", Ui.tip("first line\nsecond", 40));
    }

    @Test
    public void aWordLongerThanALineIsCut() {
        String tip = Ui.tip("see https://abcdefghij.supabase.co/rest now", 10);
        for (String line : tip.split("\n")) assertTrue(line, line.length() <= 10);
        assertEquals("nothing is lost", "seehttps://abcdefghij.supabase.co/restnow", tip.replaceAll("[\n ]", ""));
    }

    @Test
    public void aTipIsNeverMarkup() {
        // A cell value an application controls is shown as it is, not escaped and not rendered.
        assertEquals("<html><b>a & b</b>", Ui.tip("<html><b>a & b</b>"));
        String longTip = Ui.tip("Original GET /rest/v1/invoices?id=eq.42 was sent as Admin A (alice@example.com, role admin) "
                + "and got 200, 1 row; replayed as User C (carol@example.com, role user), it got the same data (200, 1 row).");
        assertTrue(longTip.contains("\n"));
        for (String line : longTip.split("\n")) assertTrue(line, line.length() <= Ui.TIP_WIDTH);
    }

    @Test
    public void nothingToShowMeansNoTip() {
        assertNull(Ui.tip(null));
        assertNull(Ui.tip(""));
        assertNull(Ui.tip("  \n "));
    }

    // ---- fakes --------------------------------------------------------------

    /** The real tab on fake Burp editors; must be called on the event thread. */
    static SupaAuthzTab newTab(IdentityStore identities, Projects projects, CoverageTracker coverage) {
        Object logging = fake(Logging.class, (m, a) -> null);
        Object ui = fake(UserInterface.class, (m, a) -> {
            if (m.equals("createHttpRequestEditor")) return editor(HttpRequestEditor.class);
            if (m.equals("createHttpResponseEditor")) return editor(HttpResponseEditor.class);
            throw new UnsupportedOperationException("UserInterface." + m);
        });
        MontoyaApi api = fake(MontoyaApi.class, (m, a) -> {
            if (m.equals("logging")) return logging;
            if (m.equals("userInterface")) return ui;
            throw new UnsupportedOperationException("MontoyaApi." + m);
        });
        SupabaseDetector detector = new SupabaseDetector();
        AuthzEngine engine = new AuthzEngine(api, identities, detector, projects, coverage, f -> { }, () -> { });
        return new SupaAuthzTab(api, identities, detector, projects, engine,
                new PublicResources(), new AccessPolicy(), coverage);
    }

    private static <T> T editor(Class<T> type) {
        JPanel panel = new JPanel();
        return fake(type, (m, a) -> m.equals("uiComponent") ? panel : null);
    }

    private interface Impl {
        Object call(String method, Object[] args);
    }

    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> type, Impl impl) {
        InvocationHandler h = (p, m, a) -> {
            switch (m.getName()) {
                case "toString": return type.getSimpleName();
                case "hashCode": return System.identityHashCode(p);
                case "equals": return p == a[0];
                default: return impl.call(m.getName(), a);
            }
        };
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h);
    }
}
