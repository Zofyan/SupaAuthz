package nl.resync.supaauthz;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Burp's right-click menu: deliberately test the selected request(s), including
 * mutations, and mark their table, RPC or bucket as intended public or shared
 * within org.
 *
 * <p>Burp builds the menu on the event thread, so what happens before the menu
 * shows is bounded. Up to {@link #PRECHECK_LIMIT} requests are looked at, which
 * is what makes the greyed-out item with its reason and the mark items
 * possible. A larger selection gets one item and nothing is inspected until it
 * is clicked; the checks then run on the engine's worker pool.
 */
final class ContextMenu implements ContextMenuItemsProvider {

    /** Largest selection that is inspected while the menu is being built. */
    static final int PRECHECK_LIMIT = 20;

    private static final String PREFIX = "SupaAuthz: ";

    private final AuthzEngine engine;
    private final SupabaseDetector detector;
    private final PublicResources publicResources;
    private final AccessPolicy policy;

    ContextMenu(AuthzEngine engine, SupabaseDetector detector, PublicResources publicResources, AccessPolicy policy) {
        this.engine = engine;
        this.detector = detector;
        this.publicResources = publicResources;
        this.policy = policy;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
        event.messageEditorRequestResponse().ifPresent(m -> selected.add(m.requestResponse()));
        return items(selected);
    }

    List<Component> items(List<HttpRequestResponse> selected) {
        if (selected.isEmpty()) return List.of();
        List<Component> items = new ArrayList<>();

        if (selected.size() > PRECHECK_LIMIT) {
            // Not inspected here. Requests that may not be tested (another host, an
            // inactive project, out of scope) are skipped by the engine and logged.
            JMenuItem item = new JMenuItem(PREFIX + "test " + selected.size() + " requests across identities");
            item.addActionListener(e -> engine.testManuallyLater(selected));
            items.add(item);
            return items;
        }

        // Tokens are only sent to an active Supabase project, so the action is
        // only offered for requests to one. Anything else gets the reason instead.
        String firstBlocker = null;
        boolean testable = false;
        Set<String> keys = new LinkedHashSet<>();
        for (HttpRequestResponse rr : selected) {
            String why = engine.manualTestBlocker(rr);
            if (why == null) testable = true;
            else if (firstBlocker == null) firstBlocker = why;
            if (rr == null || rr.request() == null) continue;
            String k = detector.resourceKey(rr.request());
            if (k != null) keys.add(k);
        }
        JMenuItem item;
        if (testable) {
            item = new JMenuItem(PREFIX + "test this request across identities");
            item.addActionListener(e -> engine.testManuallyLater(selected));
        } else {
            item = new JMenuItem(PREFIX + "cannot test this request: " + firstBlocker);
            item.setEnabled(false);
        }
        items.add(item);

        // Mark / unmark the table, RPC or bucket of the selected request(s).
        items.addAll(SupaAuthzTab.publicMenuItems(keys, publicResources, PREFIX));
        items.addAll(SupaAuthzTab.orgSharedMenuItems(keys, policy, PREFIX));
        return items;
    }
}
