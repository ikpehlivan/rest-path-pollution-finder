package pathpollution;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public class PathPollutionExtension implements BurpExtension, ContextMenuItemsProvider {

    private static final String NAME = "REST Path Pollution Finder";

    // One request at a time keeps the comparisons clean and the load on the target low.
    private final ThreadPoolExecutor worker =
            new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>());
    private volatile boolean cancelled;
    private volatile boolean unloaded;
    private MontoyaApi api;
    private PathPollutionCheck check;
    private boolean hasScanner;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        ResultsTab tab = new ResultsTab(api, this::cancel);
        this.check = new PathPollutionCheck(api, tab);
        this.hasScanner = api.burpSuite().version().edition() != BurpSuiteEdition.COMMUNITY_EDITION;
        api.extension().setName(NAME);
        api.userInterface().registerContextMenuItemsProvider(this);
        api.userInterface().registerSuiteTab("Path Pollution", tab.component());
        // Community Edition has no scanner and no issue list, so results only go to the tab there.
        if (hasScanner) {
            api.scanner().registerActiveScanCheck(check, ScanCheckType.PER_INSERTION_POINT);
        }
        api.extension().registerUnloadingHandler(() -> {
            unloaded = true;
            cancelled = true;
            check.unload();
            worker.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded. Right-click a request to start a check.");
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
        event.messageEditorRequestResponse().ifPresent(editor -> {
            if (selected.isEmpty()) {
                selected.add(editor.requestResponse());
            }
        });
        if (selected.isEmpty()) {
            return List.of();
        }
        JMenuItem item = new JMenuItem("Check for REST path pollution");
        item.addActionListener(action -> selected.forEach(this::queue));
        return List.of(item);
    }

    private void queue(HttpRequestResponse message) {
        // Queued work may wait a long time, so keep it on disk rather than in memory.
        HttpRequestResponse stored = message.copyToTempFile();
        cancelled = false;
        worker.execute(() -> checkAllParameters(stored.request()));
    }

    /** Drops queued checks and stops the running one before its next request. */
    private void cancel() {
        cancelled = true;
        worker.getQueue().clear();
    }

    private void checkAllParameters(HttpRequest request) {
        try {
            api.logging().logToOutput("Checking " + request.url());
            for (ParsedHttpParameter parameter : request.parameters()) {
                try {
                    Finding finding = check.test(request, parameter, api.http(), () -> cancelled);
                    if (finding != null && hasScanner) {
                        api.siteMap().add(PathPollutionCheck.issue(finding));
                    }
                } catch (RuntimeException e) {
                    // One failing parameter must not hide the results for the others.
                    if (!unloaded) {
                        api.logging().logToError("Check failed for parameter " + parameter.name(), e);
                    }
                }
            }
            api.logging().logToOutput("Finished " + request.url());
        } catch (InterruptedException e) {
            if (!unloaded) {
                api.logging().logToOutput("Check cancelled");
            }
        } catch (Throwable e) {
            // Burp does not report exceptions from background threads.
            if (!unloaded) {
                api.logging().logToError("Check failed", e);
            }
        }
    }
}
