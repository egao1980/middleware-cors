# middleware-cors

`cors-handler`, the CORS mixin of [middleware-protocol](https://github.com/egao1980/middleware-protocol): CORS response headers and preflight answers, conformant to the [WHATWG Fetch Standard](https://fetch.spec.whatwg.org/) (3.3 CORS protocol, 4.8, 4.10, "CORS protocol and HTTP caches").

- Options `:cors-origins`, `:cors-methods`, `:cors-allow-headers`, `:cors-expose-headers`, `:cors-credentials`, `:cors-max-age`, `:cors-send-wildcard`, `:cors-policy`; each may also be a function of the request.
- The allow / deny decisions run on [policy-protocol](https://github.com/egao1980/policy-protocol). `cors-decision` and `explain-cors` say why a request was refused: the refused origin, method or header names, the rule that refused it and what is allowed, e.g. `CORS request refused: origin "https://evil.example" (rule origin-not-allowed, layer cors-options). The origin is not in the allowed origins (https://a.example).` A refusal signals `cors-request-refused`; its `cors-refused-reason` is that same line. `:cors-policy` adds a policy layer (also loadable from JSON / TOML) that can only tighten.
- Thread safe: no process-wide lock. A slow `cors-policy` method blocks no other request.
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

Spec evidence: the [cl-stack-demos `harness/middleware`](https://github.com/egao1980/cl-stack-demos/tree/main/harness/middleware) demo (a browser-side oracle and a 19-row checklist); `tests/spec-test.lisp` pins its cases.

```sh
cl-repo test --system middleware-cors
```

## Changes

- 0.3.1: one `cors-options` policy again (#15): the per-action defaults are scoped to their action (policy-protocol#10, `:for-action`); no per-action policies, no `other-action-*` permits, no per-check policy lookup. Same refusals; permits name their own rule. Needs policy-protocol 0.4.0.
- 0.3.0: no global lock (#10); options layers back on `:forbid-overrides`, one per action, each with a named default forbid (`origin-not-allowed`, `method-not-allowed`, `header-not-allowed`); option values match as `(:exact ...)` patterns. Needs policy-protocol 0.3.0.
- 0.2.2: refusals name a rule and say what is allowed (#12).

## License

MIT, see [LICENSE](LICENSE).
