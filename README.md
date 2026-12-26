<p align="center">
  <img src="docs/images/logo.png" alt="REST Path Pollution Finder logo" width="140">
</p>

<h1 align="center">REST Path Pollution Finder</h1>

<p align="center">A Burp extension for spotting parameters that end up inside the path of a server-side API call.</p>

Say a password reset form sends `username=administrator`, and behind the scenes the app does this:

    GET /api/v1/users/administrator/field/email

If the value goes in unencoded, you can steer that internal request with `../` and `#`. The annoying
part is that nothing in the request you see hints at a path, so it's easy to walk right past it.

This extension pokes at each parameter and tells you if it behaves like it's sitting in a path.

![Finding on a Web Security Academy lab](docs/images/academy-lab.png)

## Using it

Right-click one or more requests, then
**Extensions > REST Path Pollution Finder > Check for REST path pollution**.

![Context menu](docs/images/context-menu.png)

Hits show up in the **Path Pollution** tab. Click one to see why it was flagged, plus the request
and response. In Burp Pro you also get an issue in the site map. **Cancel checks** stops whatever
is running.

Burp Pro also runs it as part of an active scan, one insertion point at a time. Community has no
scanner, so there you start it from the menu.

It looks at URL parameters, form body parameters and JSON strings. Anything with `csrf` in its
name is left alone. If nothing seems to happen, have a look at the extension's Output tab.

## What it actually checks

![How it works](docs/images/how-it-works.svg)

- `./x` and `zq/../x` answer like `x`, but `.zq/x` and `zq/..zq/x` don't. Something is resolving
  dot segments.
- `x#` and `x?` answer the same, but not like `xzq` or `x!`. Something is cutting the path. This is
  weaker evidence, so on its own it's marked as tentative.

Each signal has to show up twice before it counts. The original request is also sent three times
up front, to learn which parts of the response change by themselves. Reflected input is ignored,
and the status code, body and `Location` header are compared.

On a hit, the value gets swapped for `../#`, `../../#` and so on, up to six levels, and you get the
list of answers. The level where the answer changes is often where you've climbed out of the API.
That's a good place to start looking for `openapi.json`.

## Try it

There's a small vulnerable server in `demo/`. It only listens on `127.0.0.1`.

    python3 demo/demo_server.py

The comments at the top of the file have four `curl` commands (three vulnerable, one safe). Send
them through Burp, select them in the Proxy history and run the check.

![Results for the demo server](docs/images/results-tab.png)

If you'd rather use a real target that's meant to be broken, the Web Security Academy lab
[Exploiting server-side parameter pollution in a REST URL](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution/lab-exploiting-server-side-parameter-pollution-in-rest-url)
works well. The extension flags `username` on the password reset request, and the answer changes
at the fourth `../`.

## Heads up

- A check sends about 25 requests per parameter. If the request sends mail or creates something,
  it'll do that every time.
- Only point it at things you're allowed to test.

What it won't catch:

- values that are already part of the URL path
- apps that need a fresh one-time token on every request
- blind cases, where the response never changes

## Don't other extensions do this?

Backslash Powered Scanner is great at general weird-input handling and does check for query
parameter pollution, so run it too. This one only cares about the REST path case and also maps the
way up to the API root. The prototype pollution extensions are about something else entirely
(JavaScript object prototypes).

## Build

You need JDK 17 or newer. The Gradle wrapper fetches the rest.

    ./gradlew build

Then add `build/libs/rest-path-pollution-finder.jar` under **Extensions > Installed > Add**.

---

Made by [Ilteris Kaan Pehlivan](https://github.com/ikpehlivan). MIT licensed.
