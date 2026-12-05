# middleware-cors

`cors-handler`, the CORS mixin of [middleware-protocol](https://github.com/egao1980/middleware-protocol): CORS response headers and preflight answers.

- Options `:cors-origins`, `:cors-methods`, `:cors-allow-headers`, `:cors-expose-headers`, `:cors-credentials`, `:cors-max-age`, `:cors-send-wildcard`; each may also be a function of the request.
- `cors-headers` gives the headers for an origin; mixins may specialize it.
- Checked against Flask-CORS 6: `tests/parity/cors_gold.py` writes `tests/gold/cors.sexp`.
- Package `middleware-cors`, nickname `stack-middleware-cors`. The file header of `src/cors.lisp` is the specification.
- HTTP request accessors are Clack-specific for now: the mixin reads headers from `clack-request` ([middleware-backend-clack](https://github.com/egao1980/middleware-backend-clack)) and passes other requests through. A later slice makes this backend-neutral.

```lisp
(asdf:load-system "middleware-cors")

(stack-middleware-clack:clack-app
 (stack-middleware:make-handler '(stack-middleware-cors:cors-handler
                                  stack-middleware-clack:clack-handler)
                                :app #'my-clack-app
                                :cors-origins '("https://app.example")
                                :cors-credentials t))
```

From [middleware-protocol 0.2.0](https://github.com/egao1980/middleware-protocol/tree/3b89e54373479b28f43eba09bcf05bcc4db93d9e) (`src/cors.lisp`, M3, middleware-protocol#4), moved with no behaviour change.

```sh
cl-repo test --system middleware-cors
# regenerate the gold file
uv run --with flask --with flask-cors python tests/parity/cors_gold.py
```

## License

MIT, see [LICENSE](LICENSE).
