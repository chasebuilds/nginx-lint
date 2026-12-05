# nginx-lint

Offline auditor for nginx configuration files. It parses `nginx.conf` and everything it includes with its own parser, builds an effective configuration (what each `server` and `location` really inherits), models how nginx routes a request to a server and a location, and reports risky settings with an id, a severity, a `file:line:col` location, an explanation and a fix.

It never runs `nginx`, never opens a network connection, and has no dependencies outside the Python standard library.

![Overview of the HTML report](docs/overview.png)

This project is not affiliated with any other tool that has a similar name. The PyPI name `nginx-lint` returned 404 (unclaimed) when checked on 2026-12-05; if it is taken by the time this is published, the distribution will get a suffix (for example `nginx-lint-offline`) while the command stays `nginx-lint`.

## Quickstart

```sh
python -m pip install -e ".[dev]"

# audit a config tree; --root maps absolute include paths (/etc/nginx/...) into a local copy
nginx-lint check examples/etc/nginx/nginx.conf --root examples

# other formats
nginx-lint check examples/etc/nginx/nginx.conf --root examples --format json
nginx-lint check examples/etc/nginx/nginx.conf --root examples --format sarif -o out/nginx.sarif
nginx-lint check examples/etc/nginx/nginx.conf --root examples --format html  -o out/report.html

# which server and location would handle this request?
nginx-lint explain examples/etc/nginx/nginx.conf shop.example.com /downloads/report.php --port 443 --root examples

# the rule catalog
nginx-lint rules -v

# generate the synthetic corpus and score precision/recall per rule
nginx-lint eval
nginx-lint eval --keep out/corpus      # keep the generated configs on disk
```

On Git Bash for Windows, set `MSYS_NO_PATHCONV=1` before `explain`, or the shell rewrites a URI such as `/downloads/x` into a Windows path.

Sample `explain` output:

```
request  shop.example.com:443 /downloads/report.php
server   server shop.example.com (443/ssl)  etc/nginx/conf.d/shop.conf:11:1
         exact name match on server_name shop.example.com
location location ~ \.php$  etc/nginx/conf.d/shop.conf:42:5
         - longest prefix location /downloads/ remembered
         - regex location ~ \.php$ matches (first regex in file order wins)
effective directives:
  root                  /srv/shop/public   (etc/nginx/conf.d/shop.conf:43:9)
  fastcgi_pass          127.0.0.1:9000   (etc/nginx/conf.d/shop.conf:44:9)
  ...
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-on` (default `medium`; `none` always exits 0) |
| 1 | at least one finding at or above `--fail-on` |
| 2 | parse error, include error or root escape |

`--only NGX011,NGX023` and `--disable NGX012` select rules. Several entry configs can be given; each is parsed on its own.

## What the parser handles

- `name args;` directives and `name args { ... }` blocks, `#` comments, single and double quoted strings.
- Escapes as nginx unescapes them: `\"`, `\'`, `\\`, `\t`, `\r`, `\n`. Any other backslash pair (for example `\.` in a regex) is kept verbatim.
- `$var` and `${var}` variables (a `{` right after `$` does not open a block).
- `include` with globs, spliced in place, matches sorted by name. A glob that matches nothing is allowed; a missing plain file is an error.
- Include safety: in-config paths are POSIX. Absolute include paths are re-rooted under `--root`; relative ones are resolved against the entry config's directory. Any path that leaves the root, lexically (`..`) or on disk after resolving symlinks, is refused. Backslashes, drive letters and NUL bytes in include paths are refused. Include cycles are detected and reported with the chain.
- Errors are reported as `file:line:col: message` (unterminated string, missing `;`, stray `}`, unclosed block with the line where it opened, include problems at the `include` line).

## Inheritance model

Exactly what is modelled:

1. Levels are `http > server > location > nested location > if`.
2. If a level sets a directive, every directive of that name from the levels above is replaced. If it sets none, the parent's value is inherited. That is nginx's rule for array directives such as `add_header` and `proxy_set_header` (inherited only when the current level has none) and the plain override rule for single-value directives such as `root` or `server_tokens`.
3. These never flow down: `location`, `if`, `listen`, `server_name`, `return`, `rewrite`, `set`, `break`, `alias`, `try_files`, `internal`, `limit_except`, the `*_pass` handlers and `add_header_inherit` itself.
4. `add_header_inherit` (nginx 1.29.3 and later): `on` (default) behaves as in 2; `off` drops the parent's headers even when the level defines none; `merge` appends the parent's headers to the level's own.
5. The `add_header` trap (rule NGX005): a location that defines any `add_header`, or sets `add_header_inherit off`, and does not repeat a security header that its parent level sends, is reported with the list of dropped headers. A location that ends in `return` is skipped. `if` blocks are not checked for this (see limits).

Not modelled: the `always` flag's effect on error responses (headers without `always` are only sent for 200, 201, 204, 206, 301, 302, 303, 304, 307 and 308), directive defaults other than `server_tokens on` and `merge_slashes on`, and module-specific merge quirks.

## Request routing model

Server selection: servers listening on the port (address is ignored) are tried by `server_name` in nginx's order: exact name, longest leading wildcard (`*.example.com`, `.example.com`), longest trailing wildcard (`mail.*`), first matching regex in file order. With no match, the `default_server` for that port answers, otherwise the first server on that port.

Location selection: exact `=` match stops the search; otherwise the longest prefix is remembered. If that prefix has nested locations they are searched first (nested regexes beat outer regexes). A `^~` prefix stops before regexes. Regex locations (`~`, `~*`) are then tried in file order and the first match wins; if none matches, the remembered prefix is used. Regexes are run with Python `re` after converting PCRE named groups; patterns Python cannot compile are skipped and `explain` says so. Predicate locations (`location $var`, nginx 1.31.5) and named locations are not routed.

## Rules

| Id | Severity | Slug | What it flags |
|---|---|---|---|
| NGX001 | medium | missing-hsts | TLS server that sends no Strict-Transport-Security |
| NGX002 | low | missing-x-content-type-options | no `X-Content-Type-Options` |
| NGX003 | medium | missing-frame-protection | neither `X-Frame-Options` nor CSP `frame-ancestors` |
| NGX004 | low | missing-referrer-policy | no `Referrer-Policy` |
| NGX005 | medium | add-header-inheritance-drop | `add_header` in a location silently drops the parent's security headers |
| NGX010 | medium | autoindex-on | `autoindex on` |
| NGX011 | high | alias-traversal | `location /static` (no slash) with `alias /path/` (slash): `/static../` reaches the parent |
| NGX012 | low | server-tokens-on | `server_tokens` on, `build`, or never set |
| NGX013 | high | weak-ssl-protocols | SSLv2, SSLv3, TLSv1 or TLSv1.1 in `ssl_protocols` |
| NGX014 | high | weak-ssl-ciphers | RC4, DES/3DES, MD5, NULL, EXPORT, anonymous, `ALL`, `LOW`, `MEDIUM` not negated |
| NGX015 | medium | missing-https-redirect | a name served over TLS is also served on plain HTTP without a redirect |
| NGX016 | high | proxy-pass-ssrf | `proxy_pass` host part built from `$arg_*`, `$http_*`, `$host`, captures, or a `set` variable fed by them |
| NGX017 | medium | proxy-untrusted-host-header | `proxy_set_header Host/X-Forwarded-Host $http_host`, or `$host` on a catch-all server |
| NGX018 | high | open-redirect | `return`/`rewrite` redirect whose scheme or host comes from client data (`$arg_*`, `$http_*`, `$request_uri` at the start, captures) |
| NGX019 | low | if-in-location | `if` inside a location with anything other than `return`, `rewrite`, `set`, `break` |
| NGX020 | medium | unbounded-client-body | `client_max_body_size 0` |
| NGX021 | info | root-in-location | `root` repeated in a location with the inherited value, or copied into several locations with none at server level |
| NGX022 | medium | merge-slashes-off | `merge_slashes off` |
| NGX023 | high | dotfiles-not-denied | routes `/.git/config` and `/.env` through the location model; flags them if the handling location serves files with no `deny all` or `return` |
| NGX024 | low | no-default-server | a port with no `default_server`, so file order picks the catch-all |

Header rules (NGX001 to NGX005) and NGX023 skip servers with a server-level `return` (redirect or `444` catch-alls). Run `nginx-lint rules -v` for the explanation and fix text of each rule.

## Evaluation

`nginx-lint eval` generates a deterministic synthetic corpus (seed 7) and scores it. Each sample is a small site (`nginx.conf` plus `conf.d/*.conf`, so includes are exercised) built from a hardened base: a `444` default server, an HTTP to HTTPS redirect, and a TLS app server with security headers, `server_tokens off` and a dotfile deny. The corpus has:

- 120 planted samples: 6 per rule, each with exactly one issue planted in one of several variants;
- 24 clean samples with near-miss patterns that should not fire (`add_header_inherit merge`, a location repeating every header, alias with matching slashes, `if` with only `return`, fixed-host redirects with `$request_uri`, CSP `frame-ancestors`, modern cipher lists with negations, `$host` on an exact-name server);
- 7 known-hard samples that the linter is expected to get wrong (listed below).

Scoring unit: (sample, rule) pairs. Numbers from `nginx-lint eval` on this commit:

| Rule | Slug | TP | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|
| NGX001 | missing-hsts | 6 | 1 | 0 | 0.86 | 1.00 |
| NGX002 | missing-x-content-type-options | 6 | 2 | 0 | 0.75 | 1.00 |
| NGX003 | missing-frame-protection | 6 | 2 | 0 | 0.75 | 1.00 |
| NGX004 | missing-referrer-policy | 6 | 2 | 0 | 0.75 | 1.00 |
| NGX005 | add-header-inheritance-drop | 6 | 0 | 1 | 1.00 | 0.86 |
| NGX010 | autoindex-on | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX011 | alias-traversal | 7 | 0 | 0 | 1.00 | 1.00 |
| NGX012 | server-tokens-on | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX013 | weak-ssl-protocols | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX014 | weak-ssl-ciphers | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX015 | missing-https-redirect | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX016 | proxy-pass-ssrf | 6 | 0 | 1 | 1.00 | 0.86 |
| NGX017 | proxy-untrusted-host-header | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX018 | open-redirect | 6 | 0 | 1 | 1.00 | 0.86 |
| NGX019 | if-in-location | 7 | 0 | 0 | 1.00 | 1.00 |
| NGX020 | unbounded-client-body | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX021 | root-in-location | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX022 | merge-slashes-off | 6 | 0 | 0 | 1.00 | 1.00 |
| NGX023 | dotfiles-not-denied | 6 | 0 | 1 | 1.00 | 0.86 |
| NGX024 | no-default-server | 6 | 0 | 0 | 1.00 | 1.00 |
| **all** | | 122 | 7 | 4 | 0.95 | 0.97 |

Every miss and false alarm comes from the hard set:

| Hard sample | Result | Why |
|---|---|---|
| open redirect through `map $arg_next $dest` | NGX018 missed | `map` is not modelled as a taint source |
| SSRF through `map $http_x_backend $be` | NGX016 missed | same |
| headers set with `more_set_headers` | NGX001 to NGX004 false alarms | headers-more is a third-party module and is not read |
| `/assets/.git/config` served through `alias /srv/repo/` | NGX023 missed | only `/.git/config` and `/.env` at the root are probed |
| `add_header` inside `if` in a location | NGX005 missed (NGX019 found) | headers inside `if` are not modelled |
| port 80 server that only serves ACME files and redirects `/` | NGX002 to NGX004 false alarms | the server has no server-level `return`, so it counts as serving content |

**Read these numbers with care.** One author wrote the generator, the labels and the rules, so the planted and clean samples measure whether the rules do what their author meant, not how they perform on configs written by other people. The perfect scores on planted samples are by construction. The hard set exists to show the known blind spots, not to estimate real-world recall. No real configs were used.

## Limits

- This is not `nginx -t`. It does not check that directives exist, that arguments are valid, that files such as certificates exist, or that the config would load.
- Only core, http, rewrite, ssl, proxy, headers, autoindex and access (`deny`) directives are understood. Other modules (headers-more, Lua, njs, `map`, `geo`, `split_clients`, upstream health checks) are parsed but not interpreted.
- `map` and `geo` outputs are not treated as tainted, so redirects and proxies through them are missed.
- `if` blocks are checked for NGX019 and walked for `return`/`rewrite`, but their `add_header` and other directives are not merged into the effective model.
- Server selection ignores listen addresses (only ports) and `server_name` values built from `$hostname`.
- Regex locations use Python `re`; PCRE-only syntax (`\Q...\E`, some verbs) is skipped with a note in `explain`.
- Relative `include` paths resolve against the entry config's directory, not nginx's compiled-in prefix.
- NGX023 probes two URIs at the root; dotfiles reachable through other aliases or roots are not found.
- The header rules evaluate the server level. A location that drops headers is reported by NGX005, not by NGX001 to NGX004.

## Synthetic data

Every config in `examples/`, `tests/` and the generated corpus is synthetic. Host names use only `example.com` and `example.test`. Paths, certificates and upstreams are invented. Nothing was taken from a real server.

## References

nginx documentation pages read while writing the rules and the routing model:

- https://nginx.org/en/docs/http/ngx_http_headers_module.html (add_header inheritance, `always`, add_header_inherit)
- https://nginx.org/en/docs/http/ngx_http_core_module.html (location order, alias, client_max_body_size, server_tokens, merge_slashes, listen, server_name)
- https://nginx.org/en/docs/http/request_processing.html (server selection and default server)
- https://nginx.org/en/docs/http/ngx_http_ssl_module.html (ssl_protocols and ssl_ciphers defaults)
- https://nginx.org/en/docs/http/ngx_http_autoindex_module.html (autoindex)
- https://nginx.org/en/docs/http/ngx_http_rewrite_module.html (return, rewrite, if)

## Development

```sh
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14.

## Related projects

- [tls-lint](https://github.com/chasebuilds/tls-lint): TLS configuration linter
- [csp-lab](https://github.com/chasebuilds/csp-lab): Content Security Policy analyzer

## License

MIT, see [LICENSE](LICENSE).
