package pathpollution;

/** The parts of an HTTP response the detector looks at. location is null without a Location header. */
record Response(int status, String body, String location) {

    Response(int status, String body) {
        this(status, body, null);
    }
}
