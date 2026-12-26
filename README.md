# rest-path-pollution-finder
Finds parameters whose value ends up in the path of a request that the server makes to an internal REST API (server-side parameter pollution in REST URLs). The visible request has no path parameter, so this is easy to miss by hand.
