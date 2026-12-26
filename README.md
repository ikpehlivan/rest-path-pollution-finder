# REST Path Pollution Finder

A Burp Suite extension that finds parameters whose value ends up in the **path** of a request
that the server makes to an internal REST API.

A password reset form sends `username=administrator`. Behind it, the application calls
`GET /api/v1/users/administrator/field/email`. If the value is not encoded, `../` and `#` change
which internal endpoint is called. This is easy to miss by hand, because the request you can see
has no path parameter at all.

![Results tab](docs/images/results-tab.png)

## How it works

![How it works](docs/images/how-it-works.svg)

The extension changes one value at a time and compares the answers.

| Signal | Reported when |
| --- | --- |
| Dot segments resolved | `./x` and `zq/../x` behave like `x`, while `.zq/x` and `zq/..zq/x` do not |
| Path truncation (tentative) | `x#` and `x?` behave alike, but unlike `xzq` and `x!` |

Each signal has to reproduce twice. Before testing, the original request is sent three times to
learn which parts of the response change on their own. Reflected input is ignored, and the status
code, body and `Location` header are compared.

After a hit, the value is replaced by one to six `../` sequences followed by `#`. The list of
answers shows where the response changes on the way to the API root.

## Usage

1. Right-click one or more requests and choose
   **Extensions > REST Path Pollution Finder > Check for REST path pollution**.

   ![Context menu](docs/images/context-menu.png)

2. Findings appear in the **Path Pollution** tab. Select one to see the explanation, the request
   and the response. In Burp Suite Professional they are also added to the site map as issues.
3. **Cancel checks** stops the running check and clears the queue.

URL parameters, form body parameters and JSON strings are checked. Parameters with `csrf` in
their name are left alone. Progress is written to the extension's Output tab.

## Try it

`demo/demo_server.py` is a small vulnerable server that only listens on `127.0.0.1`.

    python3 demo/demo_server.py

The commands at the top of that file send three vulnerable requests and one safe request
through Burp. Select them in the Proxy history and run the check.

The Web Security Academy lab
[Exploiting server-side parameter pollution in a REST URL](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution/lab-exploiting-server-side-parameter-pollution-in-rest-url)
is a good target. On its password reset request the extension reports `username`, and the depth
list shows the response changing at the fourth `../`, which is where the API root is left.

![Finding on the Academy lab](docs/images/academy-lab.png)

## Related extensions

Backslash Powered Scanner looks for suspicious input transformations in general and can detect
query parameter pollution. This extension concentrates on the REST path case: dot segment
resolution, path truncation and finding the API root. The prototype pollution extensions deal
with a different vulnerability, JavaScript object prototypes.

## Caution

A check re-sends the request about 25 times per parameter. Requests that change state, for
example by sending e-mail or creating an order, will do so every time. Only test systems you
are authorised to test.

## Limitations

- Values that are already segments of the URL path are not checked.
- A token that must change with every request will make the check report unstable responses or
  no effect.
- Blind cases, where the response never changes, are not detected.

## Build

JDK 17 or newer is required. The Gradle wrapper downloads everything else.

    ./gradlew build

Load `build/libs/rest-path-pollution-finder.jar` under **Extensions > Installed > Add**.

## Author

Ilteris Kaan Pehlivan. Released under the [MIT License](LICENSE).
