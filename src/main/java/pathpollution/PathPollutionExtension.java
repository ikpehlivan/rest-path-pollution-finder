package pathpollution;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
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
    private ResultsTab tab;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.tab = new ResultsTab(api, this::cancel);
        api.extension().setName(NAME);
        api.userInterface().registerContextMenuItemsProvider(this);
        api.userInterface().registerSuiteTab("Path Pollution", tab.component());
        api.extension().registerUnloadingHandler(() -> {
            unloaded = true;
            cancelled = true;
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
        worker.execute(() -> check(stored.request()));
    }

    /** Drops queued checks and stops the running one before its next request. */
    private void cancel() {
        cancelled = true;
        worker.getQueue().clear();
    }

    private void check(HttpRequest request) {
        try {
            api.logging().logToOutput("Checking " + request.url());
            for (ParsedHttpParameter parameter : request.parameters()) {
                try {
                    checkParameter(request, parameter);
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

    private void checkParameter(HttpRequest request, ParsedHttpParameter parameter) throws InterruptedException {
        if (cancelled) {
            throw new InterruptedException();
        }
        HttpParameterType type = parameter.type();
        boolean inUrl = type == HttpParameterType.URL;
        if (!inUrl && type != HttpParameterType.BODY && type != HttpParameterType.JSON) {
            return;
        }
        String name = parameter.name();
        if (name.toLowerCase(Locale.ROOT).contains("csrf")) {
            return;
        }

        // ISO-8859-1 maps every byte to one char, so offsets stay valid and nothing is re-encoded.
        String text = inUrl ? request.path()
                : new String(request.body().getBytes(), StandardCharsets.ISO_8859_1);
        int shift = inUrl ? request.method().length() + 1 : request.bodyOffset();
        Splice splice = Splice.of(text,
                parameter.valueOffsets().startIndexInclusive() - shift,
                parameter.valueOffsets().endIndexExclusive() - shift,
                parameter.value(), type == HttpParameterType.JSON);
        if (splice == null) {
            api.logging().logToOutput("Skipped parameter " + name + ": empty or not locatable");
            return;
        }

        HttpRequestResponse[] evidence = new HttpRequestResponse[1];
        Detector detector = new Detector(splice.decodedValue(), probe -> {
            if (cancelled) {
                throw new InterruptedException();
            }
            String changed = splice.apply(probe);
            HttpRequest mutated = inUrl ? request.withPath(changed)
                    : request.withBody(ByteArray.byteArray(changed.getBytes(StandardCharsets.ISO_8859_1)));
            HttpRequestResponse sent = api.http().sendRequest(mutated);
            if (!sent.hasResponse()) {
                throw new IllegalStateException("No response from " + request.url());
            }
            // Keep the clearest example to show the tester.
            if (probe.suffix().equals("#") || (evidence[0] == null && probe.prefix().equals("./"))) {
                evidence[0] = sent;
            }
            return new Response(sent.response().statusCode(),
                    new String(sent.response().body().getBytes(), StandardCharsets.UTF_8),
                    sent.response().headerValue("Location"));
        });

        Detector.Result result = detector.run();
        api.logging().logToOutput(request.url() + " [" + name + "] " + result.verdict().label());
        if (result.found()) {
            report(new Finding(request.url(), name, result, evidence[0].copyToTempFile()));
        }
    }

    private void report(Finding finding) {
        SwingUtilities.invokeLater(() -> tab.add(finding));
        boolean strong = finding.result().verdict() != Detector.Verdict.TRUNCATION;
        api.siteMap().add(AuditIssue.auditIssue(
                "Server-side parameter pollution in REST path",
                "<pre>" + escape(finding.description()) + "</pre>",
                "Do not build internal request paths from user input. Allow-list the value and URL-encode it.",
                finding.url(),
                AuditIssueSeverity.MEDIUM,
                strong ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                "A user-supplied value appears to be placed in the path of a request made by the server.",
                null,
                AuditIssueSeverity.HIGH,
                finding.evidence()));
    }

    private static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
