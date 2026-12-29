"""Offline regression checks for this static site. Run with python3 -B."""
from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
from ipaddress import ip_address
import os
from pathlib import Path
import re
from urllib.parse import unquote, urljoin, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SITE = "https://e4symp.com"
NOTE = "/notes/fail-closed-tool-guards-for-coding-agents/"
TITLE = "Fail-Closed Tool Guards for Coding Agents: Why Deny-by-Default Beats Prompt Rules"
GUARD = "https://github.com/e4symp/agent-guard"
SECURITY = "/.well-known/security.txt"


def check(ok, message):
    if not ok:
        raise SystemExit("FAIL " + message)


def read(name):
    return (ROOT / name.lstrip("/")).read_text(encoding="utf-8")


def privacy(files):
    patterns = {
        "local path": r"(?i)/(?:users|home|private|volumes|var/folders|tmp)/|[a-z]:[\\/]users[\\/]|file:/{2}",
        "email": r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}",
        "credential": r"(?i)-----BEGIN [\w ]*PRIVATE KEY|(?:AKIA|ASIA)[A-Z0-9]{16}|(?:gh[pousr]_|github_pat_|sk-|AIza|xox[baprs]-)[\w-]{16,}|bearer\s+[\w.-]{12,}|(?:password|api[_-]?key|secret|token)\s*[:=]\s*['\"]?[\w/-]{8,}",
    }
    user = os.environ.get("USER", "")
    for f in files:
        data = f.read_bytes()
        if f.suffix == ".jpg":
            check(not any(x in data for x in (b"Exif", b"xap/1.0", b"Photoshop", b"\xff\xfe")), "JPEG metadata")
        text = unquote(data.decode("utf-8", errors="replace"))
        if len(user) >= 4 and user.casefold() not in {"root", "user", "runner", "admin", "test", "e4symp"}:
            check(not re.search(r"(?<![\w-])" + re.escape(user) + r"(?![\w-])", text, re.I), "local account name")
        for label, pattern in patterns.items():
            check(not re.search(pattern, text), label + " detected")
        for candidate in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}\b|[\da-fA-F:]*:[\da-fA-F:]+:[\da-fA-F:]*", text):
            try:
                address = ip_address(candidate)
            except ValueError:
                continue
            check(not address.is_global, "public IP detected")
    print(f"PASS privacy: {len(files)} files, 0 pattern hits; JPEG metadata checks")


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path = path
        self.stack = []
        self.tags = Counter()
        self.ids = set()
        self.refs = []
        self.urls = []
        self.links = {}
        self.active_link = None
        self.heading = 0
        self.title = ""
        self.h1 = ""
        self.words = []
        self.feed(read(path))
        self.close()
        for tag in "doctype html head title body header main h1 canonical stylesheet viewport".split():
            self.require(self.tags[tag] == 1, tag)
        self.require(not self.stack and self.title.strip() and self.h1.strip(), "structure")
        self.require(set(self.refs) <= self.ids, "label references")

    def require(self, ok, label):
        check(ok, self.path + " " + label)

    def handle_decl(self, decl):
        self.require(decl.lower() == "doctype html", "doctype")
        self.tags["doctype"] += 1

    def handle_starttag(self, tag, attrs):
        self.require(tag in "html head meta title link body header a div span input label main article section h1 h2 h3 h4 h5 h6 p ul li strong em code pre time".split(), "unexpected element")
        a = dict(attrs)
        self.require(len(a) == len(attrs) and not any(k.startswith("on") or k in
                     ("style", "ping", "src", "srcset", "http-equiv", "background") for k in a), "unsafe attribute")
        self.tags[tag] += 1
        if "id" in a:
            self.require(a["id"] and a["id"] not in self.ids, "duplicate or empty ID")
            self.ids.add(a["id"])
        for key in ("for", "aria-labelledby", "aria-describedby"):
            self.refs.extend(a.get(key, "").split())
        if tag == "html":
            self.require(a.get("lang") == "en", "language")
        if tag == "meta" and a.get("name") == "viewport":
            self.tags["viewport"] += 1
            self.require(a.get("content") == "width=device-width, initial-scale=1", "viewport")
        if tag == "meta" and (a.get("property") in ("og:url", "og:image") or a.get("name") == "twitter:image"):
            self.require(a["content"].startswith(SITE + "/"), "social URL")
            self.urls.append(a["content"])
        if tag in ("a", "link"):
            url = a.get("href")
            self.require(url and not re.search(r"[\s\\]", url), "href")
            self.urls.append(url)
            if tag == "link":
                rel = a.get("rel")
                expected = {"canonical": SITE + self.path.removesuffix("index.html"),
                            "stylesheet": "/styles.css?v=4"}
                self.require(rel in expected and url == expected[rel], "resource or canonical")
                self.tags[rel] += 1
            else:
                self.active_link = url
                self.links.setdefault(url, [])
            if a.get("target") == "_blank":
                self.require({"noopener", "noreferrer"} <= set(a.get("rel", "").split()), "external rel")
        if re.fullmatch("h[1-6]", tag):
            level = int(tag[1])
            self.require(level <= self.heading + 1, "heading order")
            self.heading = level
        if tag in ("head", "body", "title", "main", "header"):
            parent = {"title": "head", "main": "body", "header": "body"}.get(tag, "html")
            self.require(self.stack[-1:] == [parent], "landmark nesting")
        if tag == "input":
            self.require(a.get("type") == "checkbox" and a.get("aria-label"), "theme control")
        if tag == "pre":
            self.require(a.get("tabindex") == "0" and a.get("aria-label"), "scroll region")
        if tag not in ("meta", "link", "input"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag == "a":
            self.active_link = None
        self.require(self.stack and self.stack.pop() == tag, "unbalanced tags")

    def handle_data(self, data):
        if self.active_link:
            self.links[self.active_link].append(data)
        if "title" in self.stack:
            self.title += data
        if "h1" in self.stack:
            self.h1 += data
        if "main" in self.stack:
            self.words.append(data)


def verify_pages(files):
    pages = {"/" + f.relative_to(ROOT).as_posix(): Page("/" + f.relative_to(ROOT).as_posix())
             for f in files if f.suffix == ".html"}
    for field in ("title", "h1"):
        check(len({" ".join(getattr(p, field).lower().split()) for p in pages.values()}) == len(pages), "duplicate " + field)
    print(f"PASS HTML: {len(pages)} pages, unique titles and h1, landmarks, labels, heading order")
    local = anchors = external = 0
    for page in pages.values():
        for raw in page.urls:
            url = urlsplit(urljoin(SITE + page.path.removesuffix("index.html"), raw))
            page.require(url.scheme == "https" and url.hostname and not url.username, "unsafe URL")
            if url.netloc != "e4symp.com":
                page.require(raw.startswith("https://") and url.hostname != "www.e4symp.com", "external URL")
                external += 1
                continue
            path = unquote(url.path)
            page.require(".." not in path.split("/"), "path traversal")
            if path.endswith("/"):
                path += "index.html"
            page.require(ROOT / path.lstrip("/") in files, "broken internal link")
            local += 1
            if url.fragment:
                page.require(path in pages and unquote(url.fragment) in pages[path].ids, "broken anchor")
                anchors += 1
    print(f"PASS links: {local} local references including {anchors} fragments, 0 broken; {external} external links not fetched")
    home, note = pages["/index.html"], pages[NOTE + "index.html"]
    check(home.links.get(NOTE) == [TITLE] and note.h1 == TITLE, "essay index")
    check(GUARD in home.urls and note.urls.count(GUARD) == 2 and "/" in note.urls, "essay links")
    check(all(s in "".join(home.words) for s in ("Zero-dependency", "supply-chain", "160 unit tests")), "Build")
    body = "".join(note.words)
    check(note.tags["h2"] == 6 and note.tags["li"] == 7 and body.count("160 unit tests") == 1
          and not re.search(r"62 unit tests|draft|router note", read(note.path), re.I), "essay content")
    print("PASS Essay #2: index, Build, 6 sections, 7 list items, 160 unit tests, project links")


def fields(lines):
    result = {}
    for line in lines:
        name, sep, value = line.strip().partition(":")
        check(sep and value.strip() and name.lower() not in result, "missing or duplicate field")
        result[name.lower()] = value.strip()
    return result


def verify_headers():
    rules = {}
    for block in read("_headers").strip().split("\n\n"):
        route, *lines = block.splitlines()
        check(route not in rules and all(line.startswith("  ") for line in lines), "header syntax")
        rules[route] = fields(lines)
    h = rules["/*"]
    for name, expected in {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "cross-origin-opener-policy": "same-origin",
    }.items():
        check(h.get(name) == expected, name)
    permissions = {x.strip() for x in h["permissions-policy"].split(",")}
    check(permissions == {k + "=()" for k in "camera microphone geolocation payment display-capture usb".split()}, "permissions")
    csp = h["content-security-policy"].split(";")
    expected = {k + " 'none'" for k in "default-src script-src object-src connect-src frame-ancestors base-uri form-action".split()}
    expected.update({"style-src 'self'", "img-src 'self'"})
    check(len(csp) == len(expected) and {x.strip() for x in csp} == expected, "CSP")
    check(set(rules) == {"/*", "/", "/index.html", "/notes/*", "/styles.css", "/*.jpg", SECURITY}, "header routes")
    for route, values in rules.items():
        if route != "/*":
            cache = "public, max-age=604800" if route == "/*.jpg" else "public, max-age=0, must-revalidate"
            check(values.get("cache-control") == cache and set(values) == ({"content-type", "cache-control"} if route == SECURITY else {"cache-control"}), "cache or override")
    check(rules[SECURITY]["content-type"] == "text/plain; charset=utf-8", "security MIME")
    contact = fields(read(SECURITY).splitlines())
    check(contact["canonical"] == SITE + SECURITY and contact["contact"] == "https://github.com/e4symp", "security contact")
    expires = datetime.strptime(contact["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    check(expires > datetime.now(timezone.utc), "expired security contact")
    print(f"PASS headers: CSP, HSTS, nosniff, DENY, COOP, referrer, permissions, cache; security.txt expires {expires.date()}")


def verify_css():
    css = re.sub(r"/\*.*?\*/", "", read("styles.css"), flags=re.S)
    check(not re.search(r"url\s*\(|@import|@font-face|image-set\(|\\(?!2022)", css, re.I), "CSS resource")
    for rule in ("overflow-x: auto", "overflow-wrap: anywhere", ":focus-visible", "prefers-reduced-motion"):
        check(rule in css, "CSS " + rule)
    print("PASS resources: 0 scripts, 0 external embeds, 0 CSS fetches")
    colors = dict(re.findall(r"--color-([\w-]+): #([0-9a-f]{6});", css))

    def luminance(name):
        rgb = [v / 255 for v in bytes.fromhex(colors[name])]
        return sum(w * (v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4)
                   for w, v in zip((.2126, .7152, .0722), rgb))

    ratios = []
    for bg, fg in (("ivory-medium", "slate-dark"), ("ivory-medium", "slate-light"), ("slate-dark", "cloud-medium")):
        lo, hi = sorted((luminance(bg), luminance(fg)))
        ratios.append((hi + .05) / (lo + .05))
    check(min(ratios) >= 4.5, "contrast")
    print("PASS CSS: wrapping, scrolling, focus, reduced motion; palette contrast (body/light secondary/dark secondary)",
          " / ".join(f"{r:.2f}:1" for r in ratios))


if __name__ == "__main__":
    files = set()
    for f in ROOT.rglob("*"):
        if f.relative_to(ROOT).parts[0] == ".git" or f in (ROOT / "AGENTS.md", ROOT / "SHA256SUMS.txt") or f.name == ".DS_Store":
            continue
        check(not f.is_symlink(), "unexpected symlink")
        if f.is_file():
            check(f.suffix in {"", ".css", ".html", ".jpg", ".md", ".py", ".txt"}
                  and not f.name.startswith(".env"), "unexpected file type")
            files.add(f)
    privacy(files)
    verify_pages(files)
    verify_headers()
    verify_css()
    print("PASS 7/7 offline checks")
