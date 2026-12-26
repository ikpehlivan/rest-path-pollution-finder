package pathpollution;

/**
 * One mutation of a parameter value, written in decoded form.
 * The sent value is prefix + original + suffix, or just prefix when the original is dropped.
 */
record Probe(String prefix, String suffix, boolean keepOriginal) {

    static Probe around(String prefix, String suffix) {
        return new Probe(prefix, suffix, true);
    }

    static Probe replace(String value) {
        return new Probe(value, "", false);
    }

    String apply(String original) {
        return keepOriginal ? prefix + original + suffix : prefix;
    }
}
