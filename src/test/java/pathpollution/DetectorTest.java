package pathpollution;

import org.junit.jupiter.api.Test;

import java.util.ArrayDeque;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class DetectorTest {

    private static Detector.Verdict check(Function<String, Response> server) throws InterruptedException {
        return new Detector("administrator", probe -> server.apply(probe.apply("administrator"))).run().verdict();
    }

    /** Models a back end that calls /api/users/{input}/field/email, like the Web Security Academy lab. */
    private static Response vulnerable(String input) {
        String url = "/api/users/" + input + "/field/email";
        int cut = url.length();
        for (char c : new char[] {'#', '?'}) {
            int at = url.indexOf(c);
            if (at >= 0) {
                cut = Math.min(cut, at);
            }
        }
        ArrayDeque<String> parts = new ArrayDeque<>();
        for (String part : url.substring(0, cut).split("/")) {
            if (part.equals("..")) {
                parts.pollLast();
            } else if (!part.equals(".") && !part.isEmpty()) {
                parts.addLast(part);
            }
        }
        String path = "/" + String.join("/", parts);
        if (path.equals("/api/users/administrator/field/email")) {
            return new Response(200, "{\"result\":\"*****@example.net\"}");
        }
        if (path.matches("/api/users/[^/]+/field/email")) {
            return new Response(404, "{\"error\":\"Invalid username\"}");
        }
        return new Response(400, "{\"error\":\"Invalid route\"}");
    }

    private static Response found(boolean ok) {
        return ok ? new Response(200, "<p>found</p>") : new Response(404, "<p>not found</p>");
    }

    @Test
    void detectsPathPollution() throws InterruptedException {
        assertEquals(Detector.Verdict.BOTH, check(DetectorTest::vulnerable));
    }

    @Test
    void ignoresNoiseAndEchoedInput() throws InterruptedException {
        int[] counter = {0};
        assertEquals(Detector.Verdict.BOTH, check(input -> {
            Response response = vulnerable(input);
            return new Response(response.status(), response.body()
                    + "<i>" + input + "</i> token=a8f3k2m9q1z7x4c6v0b" + counter[0]++);
        }));
    }

    @Test
    void exactLookupIsClean() throws InterruptedException {
        assertEquals(Detector.Verdict.NONE, check(input -> found(input.equals("administrator"))));
    }

    @Test
    void parameterWithoutEffectIsSkipped() throws InterruptedException {
        assertEquals(Detector.Verdict.NO_EFFECT, check(input -> found(true)));
    }

    @Test
    void echoingSearchPageHasNoEffect() throws InterruptedException {
        assertEquals(Detector.Verdict.NO_EFFECT,
                check(input -> new Response(200, "<p>No results for " + input + "</p>")));
    }

    @Test
    void strippingPunctuationIsClean() throws InterruptedException {
        assertEquals(Detector.Verdict.NONE,
                check(input -> found(input.replaceAll("[^A-Za-z]", "").equals("administrator"))));
    }

    @Test
    void rejectingSpecialCharactersIsClean() throws InterruptedException {
        assertEquals(Detector.Verdict.NONE, check(input -> input.matches("[A-Za-z]+")
                ? found(input.equals("administrator"))
                : new Response(400, "<p>bad characters</p>")));
    }

    @Test
    void redirectTargetIsPartOfTheResponse() throws InterruptedException {
        assertEquals(Detector.Verdict.BOTH, check(input -> {
            Response response = vulnerable(input);
            return new Response(302, "", "/next?state=" + response.status());
        }));
    }

    @Test
    void unstablePageIsReportedAsSuch() throws InterruptedException {
        int[] status = {200};
        assertEquals(Detector.Verdict.UNSTABLE, check(input -> new Response(status[0]++, "x")));
    }

    @Test
    void splicesOnlyTheSelectedValue() {
        String body = "csrf=abc&username=admin&x=1";
        Splice splice = Splice.of(body, 18, 23, "admin", false);
        assertEquals("csrf=abc&username=./admin%23&x=1", splice.apply(Probe.around("./", "#")));
        assertEquals("csrf=abc&username=../%23&x=1", splice.apply(Probe.replace("../#")));
    }

    @Test
    void splicesJsonWithoutUrlEncoding() {
        Splice splice = Splice.of("{\"u\":\"admin\"}", 6, 11, "admin", true);
        assertEquals("{\"u\":\"admin#\"}", splice.apply(Probe.around("", "#")));
        assertNull(Splice.of("{\"u\":\"admin\"}", 0, 3, "admin", true));
    }
}
