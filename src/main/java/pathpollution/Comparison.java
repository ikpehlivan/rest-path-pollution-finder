package pathpollution;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/** Decides whether two responses mean the same thing, ignoring echoed input and per-request noise. */
final class Comparison {

    private static final Pattern WORD = Pattern.compile("[A-Za-z0-9_+=-]+|[^\\sA-Za-z0-9_+=-]");
    private static final Pattern RANDOM = Pattern.compile("(?=[A-Za-z0-9_+=-]*\\d)[A-Za-z0-9_+=-]{16,}|\\d{6,}");

    private final String original;
    private final Set<String> volatileWords = new HashSet<>();

    Comparison(String original) {
        this.original = original;
    }

    /** Learns which words change between identical requests. Returns false if the page is too unstable. */
    boolean calibrate(List<Response> baselines) {
        Set<String> common = null;
        Set<String> all = new HashSet<>();
        for (Response response : baselines) {
            Set<String> words = new HashSet<>(words(response, original));
            all.addAll(words);
            if (common == null) {
                common = words;
            } else {
                common.retainAll(words);
            }
        }
        if (common != null) {
            all.removeAll(common);
        }
        volatileWords.addAll(all);
        Response first = baselines.get(0);
        return baselines.stream().allMatch(other -> same(first, original, other, original));
    }

    boolean same(Response a, String sentA, Response b, String sentB) {
        if (a.status() != b.status()) {
            return false;
        }
        List<String> left = words(a, sentA);
        List<String> right = words(b, sentB);
        left.removeIf(volatileWords::contains);
        right.removeIf(volatileWords::contains);
        return left.equals(right);
    }

    private List<String> words(Response response, String sent) {
        // Redirects often differ only in where they point.
        String body = response.location() == null ? response.body() : response.location() + "\n" + response.body();
        for (String echo : echoes(sent)) {
            body = body.replace(echo, "\u00a7");
        }
        List<String> words = new ArrayList<>();
        var matcher = WORD.matcher(RANDOM.matcher(body).replaceAll("\u00a4"));
        while (matcher.find()) {
            words.add(matcher.group());
        }
        return words;
    }

    /** Every spelling in which the server may reflect what was sent, longest first. */
    private List<String> echoes(String sent) {
        Set<String> echoes = new LinkedHashSet<>();
        for (String value : new String[] {sent, original}) {
            if (value.length() < 3) {
                continue;
            }
            echoes.add(value);
            echoes.add(URLEncoder.encode(value, StandardCharsets.UTF_8));
            echoes.add(value.replace("/", "\\/"));
            echoes.add(value.replace("/", "&#x2F;"));
            echoes.add(value.replace("/", "&#47;"));
        }
        List<String> ordered = new ArrayList<>(echoes);
        Collections.sort(ordered, Comparator.comparingInt(String::length).reversed());
        return ordered;
    }
}
