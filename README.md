# middleware-cors

`cors-handler`, the CORS mixin of [middleware-protocol](https://github.com/egao1980/middleware-protocol): CORS response headers and preflight answers, conformant to the [WHATWG Fetch Standard](https://fetch.spec.whatwg.org/) (3.3 CORS protocol, 4.8, 4.10, "CORS protocol and HTTP caches").

`origin-guard-handler`, the Host / Origin guard for local servers (DNS rebinding, cross-site POSTs): 403 unless Host and Origin name the server.

- Options `:cors-origins`, `:cors-methods`, `:cors-allow-headers`, `:cors-expose-headers`, `:cors-credentials`, `:cors-max-age`, `:cors-send-wildcard`, `:cors-policy`; each may also be a function of the request.
- The allow / deny decisions run on [policy-protocol](https://github.com/egao1980/policy-protocol). `cors-decision` and `explain-cors` say why a request was refused: the refused origin, method or header names, the rule that refused it and what is allowed, e.g. `CORS request refused: origin "https://evil.example" (rule origin-not-allowed, layer cors-options). The origin is not in the allowed origins (https://a.example).` A refusal signals `cors-request-refused`; its `cors-refused-reason` is that same line. `:cors-policy` adds a policy layer (also loadable from JSON / TOML) that can only tighten.
- Thread safe: no process-wide lock. A slow `cors-policy` method blocks no other request.
- `:cors-credentials t` needs listed origins: with `:cors-origins :all` it signals `cors-credentials-origins-error` (a `cors-option-error`). `:all-with-credentials` is the explicit opt-in; `"null"` is still refused with credentials.
- `cors-headers` gives the headers for an origin; mixins may specialize it.
- Package `middleware-cors`, nickname `stack-middleware-cors`. The file header of `src/cors.lisp` is the specification. Brief: [cl-stack middleware.md, M3](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/middleware.md).
- HTTP request accessors are Clack-specific for now: the mixin reads headers from `clack-request` ([middleware-backend-clack](https://github.com/egao1980/middleware-backend-clack)) and passes other requests through.

```lisp
(asdf:load-system "middleware-cors")

(stack-middleware-clack:clack-app
 (stack-middleware:make-handler '(stack-middleware-cors:cors-handler
                                  stack-middleware-clack:clack-handler)
                                :app #'my-clack-app
                                :cors-origins '("https://app.example")
                                :cors-credentials t))
```

### Host / Origin guard

```lisp
(stack-middleware-cors:wrap-origin-guard #'my-clack-app
                                         :allowed-hosts '("api.example")       ; or :any behind a proxy
                                         :allowed-origins '("https://app.example"))
```

- Host must be `localhost`, `127.0.0.1`, `[::1]` or an `:allowed-hosts` entry (`"name"` = the bound port, `"name:port"`); exact match, no prefixes. Missing or malformed Host: 403.
- Origin, when sent, must name one of those (or be in `:allowed-origins`, which replaces that rule). `null` is refused.
- Mixin form: `(make-handler '(origin-guard-handler clack-handler) :app app :origin-guard-allowed-hosts …)`. Decided on policy-protocol: `origin-guard-decision`, `origin-guard-policy`, `:origin-guard-policy` layer; a refusal signals `origin-guard-refused` before the 403.

Spec evidence: the [cl-stack-demos `harness/middleware`](https://github.com/egao1980/cl-stack-demos/tree/main/harness/middleware) demo (a browser-side oracle and a 19-row checklist); `tests/spec-test.lisp` pins its cases.

```sh
cl-repo test --system middleware-cors
```

## Changes

- 0.4.0: `origin-guard-handler` / `wrap-origin-guard`, the Host / Origin guard moved from mcp-backend-streamable-http, on policy-protocol (#18). `:cors-credentials` with `:cors-origins :all` signals `cors-credentials-origins-error`; opt in with `:all-with-credentials`, which never covers `null` with credentials (#17). Breaking for `:cors-credentials t` without listed origins.

- 0.3.1: one `cors-options` policy again (#15): the per-action defaults are scoped to their action (policy-protocol#10, `:for-action`); no per-action policies, no `other-action-*` permits, no per-check policy lookup. Same refusals; permits name their own rule. Needs policy-protocol 0.4.0.
- 0.3.0: no global lock (#10); options layers back on `:forbid-overrides`, one per action, each with a named default forbid (`origin-not-allowed`, `method-not-allowed`, `header-not-allowed`); option values match as `(:exact ...)` patterns. Needs policy-protocol 0.3.0.
- 0.2.2: refusals name a rule and say what is allowed (#12).

## License

MIT, see [LICENSE](LICENSE).
