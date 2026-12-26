package pathpollution;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;

import javax.swing.SwingUtilities;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.function.BooleanSupplier;

/** Tests one parameter. Used by Burp's scanner and by the context menu. */
final class PathPollutionCheck implements ActiveScanCheck {

    private static final String NAME = "Server-side parameter pollution in REST path";
    private static final String MARKER = "zqinsertionpoint";

    private final MontoyaApi api;
    private final ResultsTab tab;
    private volatile boolean unloaded;

    PathPollutionCheck(MontoyaApi api, ResultsTab tab) {
        this.api = api;
        this.tab = tab;
    }

    void unload() {
        unloaded = true;
    }

    @Override
    public String checkName() {
        return NAME;
    }

    @Override
    public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint insertionPoint, Http http) {
        try {
            ParsedHttpParameter parameter = parameterAt(base.request(), insertionPoint);
            if (parameter != null) {
                Finding finding = test(base.request(), parameter, http, () -> unloaded);
                if (finding != null) {
                    return AuditResult.auditResult(issue(finding));
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException e) {
            if (!unloaded) {
                api.logging().logToError("Scan check failed for " + insertionPoint.name(), e);
            }
        }
        return AuditResult.auditResult(List.of());
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue newIssue, AuditIssue existingIssue) {
        boolean duplicate = newIssue.name().equals(existingIssue.name())
                && summary(newIssue).equals(summary(existingIssue));
        return duplicate ? ConsolidationAction.KEEP_EXISTING : ConsolidationAction.KEEP_BOTH;
    }

    /** URL, parameter and signals. Response snippets can differ between runs. */
    private static String summary(AuditIssue issue) {
        return issue.detail().split("Responses when", 2)[0];
    }

    /** Puts a marker at the insertion point to see which request parameter it stands for. */
    private static ParsedHttpParameter parameterAt(HttpRequest request, AuditInsertionPoint insertionPoint) {
        List<ParsedHttpParameter> original = request.parameters();
        List<ParsedHttpParameter> marked = insertionPoint
                .buildHttpRequestWithPayload(ByteArray.byteArray(MARKER))
                .parameters();
        if (original.size() != marked.size()) {
            return null;
        }
        for (int i = 0; i < marked.size(); i++) {
            if (marked.get(i).type() == original.get(i).type() && marked.get(i).value().contains(MARKER)) {
                return original.get(i);
            }
        }
        return null;
    }

    /** Returns null if the parameter is not supported or nothing was found. */
    Finding test(HttpRequest request, ParsedHttpParameter parameter, Http http, BooleanSupplier stop)
            throws InterruptedException {
        if (stop.getAsBoolean()) {
            throw new InterruptedException();
        }
        HttpParameterType type = parameter.type();
        boolean inUrl = type == HttpParameterType.URL;
        if (!inUrl && type != HttpParameterType.BODY && type != HttpParameterType.JSON) {
            return null;
        }
        String name = parameter.name();
        if (name.toLowerCase(Locale.ROOT).contains("csrf")) {
            return null;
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
            return null;
        }

        HttpRequestResponse[] evidence = new HttpRequestResponse[1];
        Detector detector = new Detector(splice.decodedValue(), probe -> {
            if (stop.getAsBoolean()) {
                throw new InterruptedException();
            }
            String changed = splice.apply(probe);
            HttpRequest mutated = inUrl ? request.withPath(changed)
                    : request.withBody(ByteArray.byteArray(changed.getBytes(StandardCharsets.ISO_8859_1)));
            HttpRequestResponse sent = http.sendRequest(mutated);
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
        if (!result.found()) {
            return null;
        }
        Finding finding = new Finding(request.url(), name, result, evidence[0].copyToTempFile());
        SwingUtilities.invokeLater(() -> tab.add(finding));
        return finding;
    }

    static AuditIssue issue(Finding finding) {
        boolean strong = finding.result().verdict() != Detector.Verdict.TRUNCATION;
        return AuditIssue.auditIssue(
                NAME,
                "<pre>" + escape(finding.description()) + "</pre>",
                "Do not build internal request paths from user input. Allow-list the value and URL-encode it.",
                finding.url(),
                AuditIssueSeverity.MEDIUM,
                strong ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                "A user-supplied value appears to be placed in the path of a request made by the server.",
                null,
                AuditIssueSeverity.HIGH,
                finding.evidence());
    }

    private static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
