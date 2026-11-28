package nl.resync.supaauthz;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.*;
import java.awt.Component;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * SupaAuthz — focused RLS / authorization oracle for Lovable + Supabase apps.
 *
 * Only ever replays sessions you authenticated yourself. Never escalates: it
 * swaps one valid bearer for another and compares the responses. Auto-tests are
 * read-only (GET/HEAD) by default.
 */
public final class SupaAuthzExtension implements BurpExtension {

    private static final String PUBLIC_KEY = "intendedPublicResources";

    /** Marks are stored in the Burp project (extension data), so they belong to this engagement. */
    private static void loadAndPersistPublicResources(MontoyaApi api, PublicResources pub) {
        try {
            PersistedObject data = api.persistence().extensionData();
            pub.load(data.getStringList(PUBLIC_KEY));
            pub.addListener(() -> {
                try {
                    PersistedList<String> list = PersistedList.persistedStringList();
                    list.addAll(pub.all());
                    data.setStringList(PUBLIC_KEY, list);
                } catch (RuntimeException e) {
                    api.logging().logToError("SupaAuthz: could not save public resources: " + e.getMessage());
                }
            });
        } catch (RuntimeException e) {
            api.logging().logToError("SupaAuthz: project persistence unavailable, public marks last until unload: "
                    + e.getMessage());
        }
    }

    private static final String PROJECTS_KEY = "projects";
    private static final String EXTRA_HOSTS_KEY = "selfHostedHosts";

    /**
     * Active / switched-off project hosts and self-hosted hosts are stored in the
     * Burp project, so reopening an engagement does not start testing whichever
     * Supabase project happens to be seen first.
     */
    private static void loadAndPersistProjects(MontoyaApi api, Projects projects, SupabaseDetector detector) {
        try {
            PersistedObject data = api.persistence().extensionData();
            PersistedList<String> hosts = data.getStringList(EXTRA_HOSTS_KEY);
            if (hosts != null) for (String h : hosts) if (h != null && !h.isBlank()) detector.extraHosts.add(h);
            projects.load(data.getStringList(PROJECTS_KEY));
            // Fired from Burp's HTTP threads and from the UI: serialise and write under one
            // lock, or a slower thread could store an older list over a newer one.
            Object saveLock = new Object();
            projects.addListener(() -> {
                synchronized (saveLock) {
                    try {
                        PersistedList<String> p = PersistedList.persistedStringList();
                        p.addAll(projects.serialise());
                        data.setStringList(PROJECTS_KEY, p);
                        PersistedList<String> h = PersistedList.persistedStringList();
                        h.addAll(detector.extraHosts);
                        data.setStringList(EXTRA_HOSTS_KEY, h);
                    } catch (RuntimeException e) {
                        api.logging().logToError("SupaAuthz: could not save projects: " + e.getMessage());
                    }
                }
            });
        } catch (RuntimeException e) {
            api.logging().logToError("SupaAuthz: project persistence unavailable, active projects last until unload: "
                    + e.getMessage());
        }
    }

    private static final String POLICY_RANKING = "policyRanking";
    private static final String POLICY_GLOBAL_ROLES = "policyGlobalRoles";
    private static final String POLICY_CLAIM_PATH = "policyOrgClaimPath";
    private static final String POLICY_ASSIGNMENTS = "policyAssignments";
    private static final String POLICY_SHARED = "policyOrgShared";

    /** Org/role rules, per-identity orgs (by sub) and shared tables are stored in the Burp project. */
    private static void loadAndPersistPolicy(MontoyaApi api, AccessPolicy policy) {
        try {
            PersistedObject data = api.persistence().extensionData();
            policy.load(data.getString(POLICY_RANKING), data.getString(POLICY_GLOBAL_ROLES),
                    data.getString(POLICY_CLAIM_PATH), data.getStringList(POLICY_ASSIGNMENTS),
                    data.getStringList(POLICY_SHARED));
            policy.addListener(() -> {
                try {
                    data.setString(POLICY_RANKING, policy.rankingText());
                    data.setString(POLICY_GLOBAL_ROLES, policy.globalRolesText());
                    String path = policy.orgClaimPath();
                    if (path == null) data.deleteString(POLICY_CLAIM_PATH);
                    else data.setString(POLICY_CLAIM_PATH, path);
                    PersistedList<String> a = PersistedList.persistedStringList();
                    a.addAll(policy.assignments());
                    data.setStringList(POLICY_ASSIGNMENTS, a);
                    PersistedList<String> sh = PersistedList.persistedStringList();
                    sh.addAll(policy.orgSharedResources());
                    data.setStringList(POLICY_SHARED, sh);
                } catch (RuntimeException e) {
                    api.logging().logToError("SupaAuthz: could not save org/role rules: " + e.getMessage());
                }
            });
        } catch (RuntimeException e) {
            api.logging().logToError("SupaAuthz: project persistence unavailable, org/role rules last until unload: "
                    + e.getMessage());
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("SupaAuthz (Lovable/Supabase RLS)");

        IdentityStore identities = new IdentityStore();
        SupabaseDetector detector = new SupabaseDetector();
        Projects projects = new Projects();
        loadAndPersistProjects(api, projects, detector);
        PublicResources publicResources = new PublicResources();
        loadAndPersistPublicResources(api, publicResources);
        AccessPolicy policy = new AccessPolicy();
        loadAndPersistPolicy(api, policy);

        CoverageTracker coverage = new CoverageTracker();

        // Forward declaration so the engine can push into the tab.
        final SupaAuthzTab[] tabRef = new SupaAuthzTab[1];

        AuthzEngine engine = new AuthzEngine(
                api, identities, detector, projects, coverage,
                finding -> { if (tabRef[0] != null) tabRef[0].addFinding(finding); },
                () -> { if (tabRef[0] != null) tabRef[0].identitiesChanged(); });

        SupaAuthzTab tab = new SupaAuthzTab(api, identities, detector, projects, engine, publicResources, policy, coverage);
        tabRef[0] = tab;

        api.http().registerHttpHandler(engine);
        api.userInterface().registerSuiteTab("SupaAuthz", tab.component());

        // Right-click → deliberately test one request (including mutations).
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                if (event.selectedRequestResponses().isEmpty()
                        && event.messageEditorRequestResponse().isEmpty()) {
                    return List.of();
                }
                List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
                event.messageEditorRequestResponse().ifPresent(m -> selected.add(m.requestResponse()));

                // Tokens are only sent to an active Supabase project, so the action is
                // only offered for requests to one. Anything else gets the reason instead.
                String firstBlocker = null;
                boolean testable = false;
                for (HttpRequestResponse rr : selected) {
                    String why = engine.manualTestBlocker(rr);
                    if (why == null) testable = true;
                    else if (firstBlocker == null) firstBlocker = why;
                }
                JMenuItem item;
                if (testable) {
                    item = new JMenuItem("SupaAuthz: test this request across identities");
                    item.addActionListener(e -> {
                        for (HttpRequestResponse rr : selected) {
                            String why = engine.testManually(rr);
                            if (why != null) api.logging().logToOutput("SupaAuthz: request not tested: " + why + ".");
                        }
                    });
                } else {
                    item = new JMenuItem("SupaAuthz: cannot test this request: " + firstBlocker);
                    item.setEnabled(false);
                }
                List<Component> items = new ArrayList<>();
                items.add(item);

                // Mark / unmark the table, RPC or bucket of the selected request(s) as intended public.
                Set<String> keys = new LinkedHashSet<>();
                for (HttpRequestResponse rr : selected) {
                    if (rr.request() == null) continue;
                    String k = detector.resourceKey(rr.request());
                    if (k != null) keys.add(k);
                }
                items.addAll(SupaAuthzTab.publicMenuItems(keys, publicResources, "SupaAuthz: "));
                items.addAll(SupaAuthzTab.orgSharedMenuItems(keys, policy, "SupaAuthz: "));
                return items;
            }
        });

        api.extension().registerUnloadingHandler(() -> {
            engine.shutdown();
            tab.dispose();
        });

        api.logging().logToOutput(
                "SupaAuthz loaded. Browse your target as each user through Burp; "
                + "identities populate automatically. Reads are tested on the fly. "
                + "Use the right-click action to test writes deliberately.");
    }
}
