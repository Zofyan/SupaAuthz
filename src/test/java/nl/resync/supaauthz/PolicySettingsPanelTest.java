package nl.resync.supaauthz;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.UserInterface;
import org.junit.Test;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JList;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;

import static org.junit.Assert.*;

/** The org and role rules as a panel in Burp's Settings window. */
public class PolicySettingsPanelTest {

    private static <T extends Component> List<T> all(Component root, Class<T> type) {
        List<T> out = new ArrayList<>();
        if (type.isInstance(root)) out.add(type.cast(root));
        if (root instanceof Container) for (Component c : ((Container) root).getComponents()) out.addAll(all(c, type));
        return out;
    }

    private static void onEdt(Runnable r) throws Exception {
        SwingUtilities.invokeAndWait(r);
    }

    private static AccessPolicy policy() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("employee < admin");
        p.setGlobalRoles("superadmin");
        p.markOrgShared("table:projects");
        return p;
    }

    @Test
    public void showsTheRulesInForce() throws Exception {
        AccessPolicy p = policy();
        onEdt(() -> {
            JComponent ui = new PolicySettingsPanel(p).uiComponent();
            List<JTextField> f = all(ui, JTextField.class);
            assertEquals(3, f.size());
            assertEquals("employee < admin", f.get(0).getText());
            assertEquals("superadmin", f.get(1).getText());
            assertEquals("", f.get(2).getText());
            assertEquals(1, all(ui, JList.class).get(0).getModel().getSize());
        });
    }

    @Test
    public void enterAppliesAFieldAndShowsHowItWasUnderstood() throws Exception {
        AccessPolicy p = policy();
        onEdt(() -> {
            List<JTextField> f = all(new PolicySettingsPanel(p).uiComponent(), JTextField.class);
            f.get(0).setText("employee, manager, admin");
            f.get(0).postActionEvent();
            assertEquals(List.of("employee", "manager", "admin"), p.ranking());
            assertEquals("employee < manager < admin", f.get(0).getText());

            f.get(2).setText(" app_metadata.org_id ");
            f.get(2).postActionEvent();
            assertEquals("app_metadata.org_id", p.orgClaimPath());
        });
    }

    @Test
    public void anUnchangedFieldDoesNotTouchThePolicy() throws Exception {
        AccessPolicy p = policy();
        AtomicInteger changes = new AtomicInteger();
        onEdt(() -> {
            List<JTextField> f = all(new PolicySettingsPanel(p).uiComponent(), JTextField.class);
            p.addListener(changes::incrementAndGet);
            for (JTextField field : f) field.postActionEvent();
        });
        assertEquals(0, changes.get());
    }

    @Test
    public void followsChangesMadeElsewhere() throws Exception {
        AccessPolicy p = policy();
        PolicySettingsPanel[] panel = new PolicySettingsPanel[1];
        onEdt(() -> panel[0] = new PolicySettingsPanel(p));
        p.setGlobalRoles("root, superadmin");   // as from another thread
        p.markOrgShared("table:teams");
        onEdt(() -> { });                       // the panel reloads on the event thread
        onEdt(() -> {
            JComponent ui = panel[0].uiComponent();
            assertEquals("root, superadmin", all(ui, JTextField.class).get(1).getText());
            assertEquals(2, all(ui, JList.class).get(0).getModel().getSize());
        });
    }

    @Test
    public void removeSelectedUnmarksASharedResource() throws Exception {
        AccessPolicy p = policy();
        onEdt(() -> {
            JComponent ui = new PolicySettingsPanel(p).uiComponent();
            all(ui, JList.class).get(0).setSelectedIndex(0);
            for (JButton b : all(ui, JButton.class)) if (b.getText().equals("Remove selected")) b.doClick(0);
        });
        assertTrue(p.orgSharedResources().isEmpty());
    }

    @Test
    public void isFoundBySearchInBurpSettings() {
        assertTrue(new PolicySettingsPanel(new AccessPolicy()).keywords().contains("SupaAuthz"));
    }

    // ---- registration ---------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> type, BiFunction<String, Object[], Object> impl) {
        InvocationHandler h = (x, m, a) -> {
            switch (m.getName()) {
                case "toString": return type.getSimpleName();
                case "hashCode": return System.identityHashCode(x);
                case "equals": return x == a[0];
                default: return impl.apply(m.getName(), a);
            }
        };
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h);
    }

    private static MontoyaApi api(UserInterface ui) {
        Logging logging = fake(Logging.class, (m, a) -> null);
        return fake(MontoyaApi.class, (m, a) -> m.equals("userInterface") ? ui : m.equals("logging") ? logging : null);
    }

    private static JButton policyButton(SupaAuthzTab tab) {
        for (JButton b : all(tab.component(), JButton.class)) if (b.getText().startsWith("Org & roles")) return b;
        throw new AssertionError("no Org & roles button");
    }

    @Test
    public void thePanelIsRegisteredAndTheTabButtonOpensBurpSettings() throws Exception {
        List<Object> registered = new ArrayList<>();
        AtomicInteger opened = new AtomicInteger();
        UserInterface ui = fake(UserInterface.class, (m, a) -> {
            if (m.equals("registerSettingsPanel")) { registered.add(a[0]); return null; }
            if (m.equals("openSettingsWindow")) { opened.incrementAndGet(); return null; }
            throw new UnsupportedOperationException(m);
        });
        onEdt(() -> {
            SupaAuthzTab tab = PlainTextUiTest.newTab(new IdentityStore(), new Projects(), new CoverageTracker());
            PolicySettingsPanel panel = new PolicySettingsPanel(new AccessPolicy());
            SupaAuthzExtension.registerPolicySettings(api(ui), tab, panel);
            assertEquals(List.of(panel), registered);
            policyButton(tab).doClick(0);
            tab.dispose();
        });
        assertEquals(1, opened.get());
    }

    @Test
    public void aBurpWithoutSettingsPanelsStillLoads() throws Exception {
        // An older Burp has no registerSettingsPanel: calling it is a NoSuchMethodError, not an exception.
        UserInterface ui = fake(UserInterface.class, (m, a) -> { throw new NoSuchMethodError(m); });
        onEdt(() -> {
            SupaAuthzTab tab = PlainTextUiTest.newTab(new IdentityStore(), new Projects(), new CoverageTracker());
            SupaAuthzExtension.registerPolicySettings(api(ui), tab, new PolicySettingsPanel(new AccessPolicy()));
            tab.dispose();
        });
    }
}
