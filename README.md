# e4symp-site

Static source for the canonical e4symp identity index: <https://e4symp.com/>.

Plain HTML and one external stylesheet. No JavaScript, no frameworks, no third-party fonts, no analytics. The light/dark toggle is pure CSS.

## Layout

```text
index.html                 home: intro, focus, notes, verified profiles
styles.css                 all styling, including the CSS-only color mode switch
notes/                     engineering notes (one directory per note)
sitemap.xml                canonical XML sitemap for home and notes
avatar.jpg                 public avatar, metadata stripped
_headers  _redirects       Cloudflare Pages security headers and host redirects
.well-known/security.txt   public security contact
```

## Offline verification

Run `python3 -B tests/verify_site.py` from the repository root. The checks use only the standard library and do not fetch external links or inspect live response headers. Bump the stylesheet query version on every page when changing CSS. HTML and CSS require revalidation.

## Local preview

```bash
python3 -m http.server 8080
```

Open <http://127.0.0.1:8080/>. Any static file server works. Note that `_headers` and `_redirects` only take effect on Cloudflare Pages.

## Build and deploy

There is no build step. Cloudflare Pages settings: framework preset `None`, build command empty, output directory `/` (repo root). Pushing to the production branch publishes the files as they are.

## Privacy and security headers

`_headers` sets a strict Content-Security-Policy (`default-src 'none'`, `script-src 'none'`, `frame-ancestors 'none'`, `form-action 'none'`), HSTS, `nosniff`, `X-Frame-Options: DENY`, a restrictive Referrer-Policy and Permissions-Policy, and `Cross-Origin-Opener-Policy: same-origin` (COOP only; no COEP/CORP headers are set). Nothing is loaded from third parties and nothing is collected.

To report a vulnerability, see [security.txt](./.well-known/security.txt).

## Scope

Only the profiles listed on e4symp.com are authentic. This repository holds the public site only: no credentials, no operational material, no other identities.

## License

[MIT](./LICENSE) © 2026 e4symp
