package pathpollution;

import burp.api.montoya.http.message.HttpRequestResponse;

/** One row of the results tab. */
record Finding(String url, String parameter, Detector.Result result, HttpRequestResponse evidence) {

    String description() {
        StringBuilder text = new StringBuilder();
        text.append("URL: ").append(url).append('\n');
        text.append("Parameter: ").append(parameter).append('\n');
        text.append("Signals: ").append(signals()).append("\n\n");
        text.append("Responses when the value is replaced by ../ sequences followed by #:\n");
        for (Detector.Depth depth : result.depths()) {
            text.append("  ").append("../".repeat(depth.level())).append("#  ->  ")
                    .append(depth.status()).append("  ").append(depth.snippet()).append('\n');
        }
        text.append("\nNext step: at a level where the response changes, look for API documentation "
                + "such as openapi.json, keeping the trailing #.");
        return text.toString();
    }

    private String signals() {
        return switch (result.verdict()) {
            case BOTH -> "dot segments are resolved, and # / ? cut the path";
            case DOT_SEGMENTS -> "dot segments are resolved";
            case TRUNCATION -> "# / ? cut the path (weaker evidence, verify manually)";
            default -> "none";
        };
    }
}
