package pathpollution;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

/** Rewrites one value inside a path or a body without touching anything around it. */
final class Splice {

    private final String text;
    private final int start;
    private final int end;
    private final boolean json;

    private Splice(String text, int start, int end, boolean json) {
        this.text = text;
        this.start = start;
        this.end = end;
        this.json = json;
    }

    /** Returns null if the offsets do not point at the expected value. */
    static Splice of(String text, int start, int end, String value, boolean json) {
        if (start < 0 || end > text.length() || start > end) {
            return null;
        }
        if (json && end - start >= 2 && text.charAt(start) == '"' && text.charAt(end - 1) == '"') {
            start++;
            end--;
        }
        String found = text.substring(start, end);
        boolean matches = found.equals(value) || (json && value.equals('"' + found + '"'));
        return matches && !found.isEmpty() ? new Splice(text, start, end, json) : null;
    }

    /** The current value as the server will read it. */
    String decodedValue() {
        String raw = text.substring(start, end);
        if (json) {
            return raw.replace("\\/", "/");
        }
        try {
            return URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return raw;
        }
    }

    String apply(Probe probe) {
        String value = probe.keepOriginal()
                ? encode(probe.prefix()) + text.substring(start, end) + encode(probe.suffix())
                : encode(probe.prefix());
        return text.substring(0, start) + value + text.substring(end);
    }

    private String encode(String part) {
        return json ? part : part.replace("#", "%23").replace("?", "%3F");
    }
}
