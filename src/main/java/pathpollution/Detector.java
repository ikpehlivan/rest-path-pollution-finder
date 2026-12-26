package pathpollution;

import java.util.ArrayList;
import java.util.List;

/**
 * Finds parameters whose value ends up inside the path of a server-side REST request.
 * It only compares responses, so it has no dependency on Burp.
 */
final class Detector {

    static final int MAX_DEPTH = 6;

    /** Sends the request with one mutated value. */
    interface Sender {
        Response send(Probe probe) throws InterruptedException;
    }

    enum Verdict {
        NONE("Not found"),
        UNSTABLE("Responses too unstable to compare"),
        NO_EFFECT("Value has no visible effect"),
        TRUNCATION("Path truncation (tentative)"),
        DOT_SEGMENTS("Dot segments resolved"),
        BOTH("Dot segments + truncation");

        private final String label;

        Verdict(String label) {
            this.label = label;
        }

        String label() {
            return label;
        }
    }

    record Depth(int level, int status, String snippet) {
    }

    record Result(Verdict verdict, List<Depth> depths) {
        boolean found() {
            return verdict == Verdict.TRUNCATION || verdict == Verdict.DOT_SEGMENTS || verdict == Verdict.BOTH;
        }
    }

    private final Sender sender;
    private final String original;
    private final Comparison comparison;

    private Response baseline;

    Detector(String original, Sender sender) {
        this.original = original;
        this.sender = sender;
        this.comparison = new Comparison(original);
    }

    Result run() throws InterruptedException {
        List<Response> baselines = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            baselines.add(send(Probe.around("", "")));
        }
        if (!comparison.calibrate(baselines)) {
            return new Result(Verdict.UNSTABLE, List.of());
        }
        baseline = baselines.get(0);

        Probe unknownProbe = Probe.around("", "zq");
        Response unknown = send(unknownProbe);
        if (matchesBaseline(unknownProbe, unknown)) {
            return new Result(Verdict.NO_EFFECT, List.of());
        }

        // Each signal must reproduce, which filters out one-off errors and rate limiting.
        boolean dots = resolvesDotSegments() && resolvesDotSegments();
        boolean truncates = truncatesPath(unknownProbe, unknown) && truncatesPath(unknownProbe, unknown);

        Verdict verdict = dots && truncates ? Verdict.BOTH
                : dots ? Verdict.DOT_SEGMENTS
                : truncates ? Verdict.TRUNCATION
                : Verdict.NONE;
        return new Result(verdict, verdict == Verdict.NONE ? List.of() : mapDepths());
    }

    /** "./x" and "zq/../x" act like "x", while the look-alikes ".zq/x" and "zq/..zq/x" do not. */
    private boolean resolvesDotSegments() throws InterruptedException {
        return likeBaseline(Probe.around("./", ""))
                && likeBaseline(Probe.around("zq/../", ""))
                && !likeBaseline(Probe.around(".zq/", ""))
                && !likeBaseline(Probe.around("zq/..zq/", ""));
    }

    /** "x#" and "x?" agree with each other, but not with an ordinary wrong value or harmless punctuation. */
    private boolean truncatesPath(Probe unknownProbe, Response unknown) throws InterruptedException {
        Probe hashProbe = Probe.around("", "#");
        Probe queryProbe = Probe.around("", "?");
        Probe bangProbe = Probe.around("", "!");
        Response hash = send(hashProbe);
        if (!same(hashProbe, hash, queryProbe, send(queryProbe))) {
            return false;
        }
        return !same(hashProbe, hash, unknownProbe, unknown)
                && !same(hashProbe, hash, bangProbe, send(bangProbe));
    }

    /** Climbs towards the API root so the tester can see where the response changes. */
    private List<Depth> mapDepths() throws InterruptedException {
        List<Depth> depths = new ArrayList<>();
        for (int level = 1; level <= MAX_DEPTH; level++) {
            Response response = send(Probe.replace("../".repeat(level) + "#"));
            String text = response.body().replaceAll("\\s+", " ").strip();
            depths.add(new Depth(level, response.status(), text.substring(0, Math.min(160, text.length()))));
        }
        return depths;
    }

    private boolean likeBaseline(Probe probe) throws InterruptedException {
        return matchesBaseline(probe, send(probe));
    }

    private boolean matchesBaseline(Probe probe, Response response) {
        return comparison.same(baseline, original, response, probe.apply(original));
    }

    private boolean same(Probe a, Response responseA, Probe b, Response responseB) {
        return comparison.same(responseA, a.apply(original), responseB, b.apply(original));
    }

    private Response send(Probe probe) throws InterruptedException {
        if (Thread.interrupted()) {
            throw new InterruptedException();
        }
        return sender.send(probe);
    }
}
