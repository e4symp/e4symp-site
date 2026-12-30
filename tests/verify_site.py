"""Offline regression checks for this static site. Run with python3 -B."""
from collections import Counter
from datetime import date, datetime, timezone
import hashlib
from html.parser import HTMLParser
from ipaddress import ip_address
import os
from pathlib import Path
import re
from urllib.parse import unquote, urljoin, urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SITE = "https://e4symp.com"
NOTE1 = "/notes/open-sourcing-a-canonical-identity-site/"
TITLE1 = "Open-Sourcing a Canonical Identity Site: Brand Isolation, Sanitization, and Restraint"
NOTE2 = "/notes/fail-closed-tool-guards-for-coding-agents/"
TITLE2 = "Fail-Closed Tool Guards for Coding Agents: Why Deny-by-Default Beats Prompt Rules"
NOTE3 = "/notes/hardening-a-fail-closed-tool-guard/"
TITLE3 = "Hardening a Fail-Closed Tool Guard: Five Lessons from 17 Parser Boundaries"
NOTE4 = "/notes/compiling-policy-once-single-source-of-truth-routing/"
TITLE4 = "Compiling Policy Once: Single-Source-of-Truth Routing Across Heterogeneous Clients"
NOTE5 = "/notes/fail-closed-dual-engine-rsi-gates/"
TITLE5 = "Fail-Closed Orchestration for Self-Improving Agent Loops: Crash Points, Cooldowns, and AST Locks"
GUARD = "https://github.com/e4symp/agent-guard"
THREAT_MODEL = "https://github.com/e4symp/agent-guard/blob/main/THREAT_MODEL.md"
SITEMAP = "/sitemap.xml"
SECURITY = "/.well-known/security.txt"
STYLESHEET = "/styles.css?v=6"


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
        self.div_regions = []
        self.tags = Counter()
        self.ids = set()
        self.refs = []
        self.urls = []
        self.links = {}
        self.note_links = []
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
        self.require(tag in "html head meta title link body header a div span input label main article section h1 h2 h3 h4 h5 h6 p ul ol li strong em code pre time table thead tbody tr th td".split(), "unexpected element")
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
                            "stylesheet": STYLESHEET}
                self.require(rel in expected and url == expected[rel], "resource or canonical")
                self.tags[rel] += 1
            else:
                self.active_link = url
                self.links.setdefault(url, [])
                if url.startswith("/notes/"):
                    self.note_links.append(url)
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
        if tag == "div":
            is_table_region = (
                "table-wrap" in a.get("class", "").split()
                and a.get("tabindex") == "0"
                and a.get("role") == "region"
                and bool(a.get("aria-label"))
            )
            self.div_regions.append(is_table_region)
        if tag == "table":
            self.require(self.stack[-1:] == ["div"] and bool(self.div_regions and self.div_regions[-1]), "table scroll region")
        if tag == "th":
            self.require(a.get("scope") in ("col", "row"), "th scope")
        if tag not in ("meta", "link", "input"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag == "a":
            self.active_link = None
        if tag == "div":
            self.require(bool(self.div_regions), "div region stack")
            self.div_regions.pop()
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

    home = pages["/index.html"]
    note1 = pages[NOTE1 + "index.html"]
    note2 = pages[NOTE2 + "index.html"]
    note3 = pages[NOTE3 + "index.html"]
    note4 = pages[NOTE4 + "index.html"]
    note5 = pages[NOTE5 + "index.html"]

    check(home.note_links == [NOTE5, NOTE4, NOTE3, NOTE2, NOTE1], "essay index order")
    check(home.links.get(NOTE1) == [TITLE1] and note1.h1 == TITLE1, "essay 1 index")
    check(home.links.get(NOTE2) == [TITLE2] and note2.h1 == TITLE2, "essay 2 index")
    check(home.links.get(NOTE3) == [TITLE3] and note3.h1 == TITLE3, "essay 3 index")
    check(home.links.get(NOTE4) == [TITLE4] and note4.h1 == TITLE4, "essay 4 index")
    check(home.links.get(NOTE5) == [TITLE5] and note5.h1 == TITLE5, "essay 5 index")
    check(all(s in "".join(home.words) for s in ("Zero-dependency", "supply-chain", "194 unit tests")), "Build")

    check(GUARD in home.urls and note2.urls.count(GUARD) == 2 and "/" in note2.urls, "essay 2 links")
    body2 = "".join(note2.words)
    check(note2.tags["h2"] == 6 and note2.tags["li"] == 7 and body2.count("160 unit tests") == 1
          and not re.search(r"62 unit tests|draft|router note", read(note2.path), re.I), "essay 2 content")
    print("PASS Essay #2: index, 6 sections, 7 list items, 160 unit tests baseline, project links")

    check(NOTE2 in note3.urls and note3.urls.count(GUARD) == 2
          and note3.urls.count(THREAT_MODEL) == 1 and "/" in note3.urls, "essay 3 links")
    body3 = "".join(note3.words)
    expected_facts = (
        "17 boundary categories",
        "160 to 194 unit tests",
        "+592 / −112 lines",
        "1,000,000-byte",
        "640 decimal digits",
        "27 test methods failed with assertion failures",
        "1 test method raised an unhandled parser error",
        "6 test methods passed on both revisions",
        "0/25 false positives",
        "0.297 / 0.430 ms",
        "0.194 / 0.268 ms",
        "0.441 ms",
        "59.461 / 65.123 ms",
        "61.602 / 67.055 ms",
        "71.323 ms",
    )
    check(note3.tags["h2"] == 6 and note3.tags["li"] == 11
          and note3.tags["table"] == 1 and note3.tags["th"] == 5 and note3.tags["tr"] == 3
          and all(fact in body3 for fact in expected_facts)
          and not re.search(r"draft|router note|todo|tbd", read(note3.path), re.I), "essay 3 content")
    print("PASS Essay #3: index, Build (194 unit tests), 6 sections, 11 list items, benchmark table, cross-links")

    check(NOTE1 in note4.urls and NOTE2 in note4.urls and "/" in note4.urls, "essay 4 links")
    body4 = "".join(note4.words)
    expected_facts4 = (
        "72 + 10 + 8 + 36 + 58 = 184",
        "200 ordered rules total",
        "205 total",
        "29-host primary subset",
        "7-host secondary subset",
        "193-rule",
        "3-host, 6-node, 4-selector",
        "5 required desktop TUN compatibility patches",
        "11 negative interception cases",
        "one outbound node plus reject",
    )
    check(note4.tags["h2"] == 7 and note4.tags["h3"] == 2
          and note4.tags["ol"] == 2 and note4.tags["ul"] == 4 and note4.tags["li"] == 21
          and note4.tags["table"] == 1 and note4.tags["th"] == 4 and note4.tags["tr"] == 6
          and all(fact in body4 for fact in expected_facts4)
          and not re.search(r"draft|router note|todo|tbd", read(note4.path), re.I), "essay 4 content")
    print("PASS Essay #4: index, 7 sections, 2 subsections, 2 ordered/4 unordered lists, intents table, cross-links")

    check(all(n in note5.urls for n in (NOTE1, NOTE2, NOTE3, NOTE4, "/")), "essay 5 links")
    body5 = "".join(note5.words)
    expected_facts5 = (
        "25 integrity anchors",
        "4 gate functions",
        "74 subprocess forced-exit interrupt points",
        "69 converged cleanly",
        "5 ambiguous-delivery points",
        "1,024 combinations",
        "512 routed to primary",
        "360 overflowed",
        "152 deferred",
        "126/126",
        "+0.5333",
        "8/8 KILLED",
        "1000/1000 OOD",
        "consecutive_no_gain=1/2",
        "clean plateau standby",
        "unattended status gated",
    )
    check(note5.tags["h2"] == 7 and note5.tags["ol"] == 2 and note5.tags["ul"] == 7
          and note5.tags["li"] == 27 and note5.tags["table"] == 2
          and note5.tags["th"] == 8 and note5.tags["tr"] == 11
          and all(fact in body5 for fact in expected_facts5)
          and not re.search(r"draft|router note|todo|tbd", read(note5.path), re.I), "essay 5 content")
    print("PASS Essay #5: index, 7 sections, 2 ordered/7 unordered lists, 2 tables, cross-links")
    return pages


def verify_sitemap(pages):
    raw = read(SITEMAP)
    check(raw.startswith('<?xml version="1.0" encoding="UTF-8"?>')
          and not re.search(r"<!(?:DOCTYPE|ENTITY)", raw, re.I), "sitemap XML prologue")
    ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    root = ET.fromstring(raw)
    check(root.tag == ns + "urlset", "sitemap root")
    locs = []
    for entry in root:
        check(entry.tag == ns + "url", "sitemap url element")
        children = {child.tag: (child.text or "").strip() for child in entry}
        check(set(children) == {ns + "loc", ns + "lastmod"} and len(children) == len(list(entry)), "sitemap fields")
        loc = children[ns + "loc"]
        date.fromisoformat(children[ns + "lastmod"])
        locs.append(loc)
    expected = {SITE + p.removesuffix("index.html") for p in pages}
    check(len(locs) == len(set(locs)) and set(locs) == expected, "sitemap canonical parity")
    print(f"PASS sitemap: {len(locs)} canonical URLs, 1:1 HTML parity, valid ISO lastmod dates")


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
    check(set(rules) == {"/*", "/", "/index.html", "/notes/*", "/styles.css", "/*.jpg", SITEMAP, SECURITY}, "header routes")
    typed_routes = {
        SITEMAP: "application/xml; charset=utf-8",
        SECURITY: "text/plain; charset=utf-8",
    }
    for route, values in rules.items():
        if route != "/*":
            cache = "public, max-age=604800" if route == "/*.jpg" else "public, max-age=0, must-revalidate"
            expected_keys = {"content-type", "cache-control"} if route in typed_routes else {"cache-control"}
            check(values.get("cache-control") == cache and set(values) == expected_keys, "cache or override")
            if route in typed_routes:
                check(values["content-type"] == typed_routes[route], route + " MIME")
    contact = fields(read(SECURITY).splitlines())
    check(contact["canonical"] == SITE + SECURITY and contact["contact"] == "https://github.com/e4symp", "security contact")
    expires = datetime.strptime(contact["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    check(expires > datetime.now(timezone.utc), "expired security contact")
    print(f"PASS headers: CSP, HSTS, nosniff, DENY, COOP, referrer, permissions, cache; security.txt expires {expires.date()}")


def verify_css():
    css = re.sub(r"/\*.*?\*/", "", read("styles.css"), flags=re.S)
    check(not re.search(r"url\s*\(|@import|@font-face|image-set\(|\\(?!2022)", css, re.I), "CSS resource")
    for rule in ("overflow-x: auto", "overflow-wrap: anywhere", ":focus-visible", "prefers-reduced-motion", "tabular-nums"):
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
    print("PASS CSS: wrapping, scrolling, focus, reduced motion, tables; palette contrast (body/light secondary/dark secondary)",
          " / ".join(f"{r:.2f}:1" for r in ratios))


def verify_checksums(files):
    manifest = ROOT / "SHA256SUMS.txt"
    check(manifest.is_file(), "missing SHA256SUMS.txt")
    recorded = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, sep, rel = line.partition("  ")
        check(sep and re.fullmatch(r"[0-9a-f]{64}", digest) and rel not in recorded, "SHA256SUMS format")
        recorded[rel] = digest
    expected_rels = {f.relative_to(ROOT).as_posix() for f in files}
    check(set(recorded) == expected_rels, "SHA256SUMS file coverage")
    for f in sorted(files):
        rel = f.relative_to(ROOT).as_posix()
        digest = hashlib.sha256(f.read_bytes()).hexdigest()
        check(recorded[rel] == digest, "SHA256 mismatch " + rel)
    print(f"PASS checksums: {len(recorded)} files verified against SHA256SUMS.txt")


if __name__ == "__main__":
    files = set()
    for f in ROOT.rglob("*"):
        if f.relative_to(ROOT).parts[0] == ".git" or f in (ROOT / "AGENTS.md", ROOT / "SHA256SUMS.txt") or f.name == ".DS_Store":
            continue
        check(not f.is_symlink(), "unexpected symlink")
        if f.is_file():
            check(f.suffix in {"", ".css", ".html", ".jpg", ".md", ".py", ".txt", ".xml"}
                  and not f.name.startswith(".env"), "unexpected file type")
            files.add(f)
    privacy(files)
    pages = verify_pages(files)
    verify_sitemap(pages)
    verify_headers()
    verify_css()
    verify_checksums(files)
    print("PASS 10/10 offline checks")
