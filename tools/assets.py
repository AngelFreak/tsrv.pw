"""Generate a static Rust routing table and precompressed representations."""
import gzip
import hashlib
import json
import sys
from pathlib import Path
import brotli

src = Path("dist")
out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
types = {".html":"text/html; charset=utf-8", ".css":"text/css; charset=utf-8",
         ".svg":"image/svg+xml", ".ico":"image/x-icon", ".woff2":"font/woff2",
         ".txt":"text/plain; charset=utf-8", ".js":"text/javascript; charset=utf-8"}
files = {p.name:p.read_bytes() for p in sorted(src.iterdir()) if p.suffix in types}

types.update({".png": "image/png", ".json": "application/manifest+json"})
for name in ('manifest.json', 'apple-touch-icon.png', 'icon-192.png', 'icon-512.png'):
    files[name] = (src / name).read_bytes()
def digest(data):
    return hashlib.sha256(data).hexdigest()[:24]


def url(name):
    return "/" + digest(files[name]) + "." + name


files["style.css"] = files["style.css"].replace(b"/sans.woff2",url("sans.woff2").encode())
notices = {
    "privacy-en": ["/privacy/en", "/privacy/en/"],
    "privacy-da": ["/privacy/", "/privacy", "/privacy/da", "/privacy/da/"],
}
for name in ("blog", "compliance", *notices):
    # Share the main navigation, footer and local font across static pages.
    home = files["index.html"].decode()
    head, rest = home.split('<main id="top">')
    footer = rest.split("</main>")[1]
    title, description, body = files[name + ".html"].decode().split("\n", 2)
    head = head.replace(home.split("<title>")[1].split("</title>")[0], title)
    head = head.replace(home.split('name="description" content="')[1].split('"')[0], description)
    canonical = notices[name][0] if name in notices else f"/{name}/"
    head = head.replace('href="https://tsrv.pw/"', f'href="https://tsrv.pw{canonical}"')
    if name == "privacy-da":
        head = head.replace('<html lang="en">', '<html lang="da">').replace('<header>', '<header lang="en">')
        footer = footer.replace('Get in touch', 'Kontakt').replace('/privacy/en">Privacy notice', '/privacy/">Privatlivspolitik').replace('Site source', 'Kildekode')
    head = head.replace('href="#', 'href="/#').replace('<script defer src="/coast.js"></script>', '')
    head = head.replace(f'href="/{name}/"', f'aria-current="page" href="/{name}/"')
    files[name + ".html"] = (head + '<main id="top" class="journal">' + body + '</main>' + footer).encode()

for page in [name for name in files if name.endswith(".html")]:
    for asset in ["style.css","sans.woff2","icon.svg","coast.js"]:
        files[page] = files[page].replace(("/"+asset).encode(),url(asset).encode())

def representation(name, data):
    (out / name).write_bytes(data)
    return f'Variant {{ data: include_bytes!("{name}"), etag: "\\"{digest(data)}\\"" }}'


def footer(mode, da):
    if mode == "standalone":
        message = "Lokal visning uden Fjord." if da else "Standalone preview without Fjord."
    elif mode == "signal":
        message = "Din browser har fravalgt statistik." if da else "Your browser has turned statistics off."
    elif mode == "off":
        message = "Besøgsstatistik er slået fra i denne browser." if da else "Site statistics are off in this browser."
    else:
        message = "Fjord tæller som standard sidevisninger på serveren." if da else "Fjord counts page requests on the server by default."
    content = f'<p>{message}</p>'
    if mode in ("on", "off"):
        if mode == "on":
            choice = "off"
            label = "Fravælg besøgsstatistik" if da else "Opt out of site statistics"
        else:
            choice = "on"
            label = "Slå besøgsstatistik til" if da else "Turn on site statistics"
        content += f'<form method="post" action="?statistics={choice}"><button type="submit">{label}</button></form>'
    return f'<div id="statistics">{content}</div>'.encode()


def variants(name, data):
    if not name.endswith(".html"):
        yield "_", name, data
        return
    assert data.count(b"<!-- statistics -->") == 1
    for mode in ("on", "off", "signal", "standalone"):
        fragment = footer(mode, name == "privacy-da.html")
        yield json.dumps(mode), mode + "-" + name, data.replace(b"<!-- statistics -->", fragment)


with (out / "routes.rs").open("w") as routes:
    print("fn lookup(path: &str, mode: &str) -> Option<Asset> { match (path, mode) {", file=routes)
    for name, data in files.items():
        ext = Path(name).suffix
        paths = ["/" + name]
        if name == "index.html":
            paths.append("/")
            # Fixed landing paths appear in Fjord's route report even if the
            # referring app sends no Referer. Share the canonical page bytes.
            paths.extend(["/r/github", "/r/linkedin", "/r/newsletter"])
        elif name[:-5] in notices and ext == ".html":
            paths = notices[name[:-5]]
        elif ext == ".html":
            paths.extend(["/" + name[:-5], "/" + name[:-5] + "/"])
        elif ext != ".txt":
            paths.append(url(name))
        for mode, output_name, content in variants(name, data):
            reps = [representation(output_name, content)]
            for suffix, compress in [(".br", brotli.compress), (".gz", lambda x: gzip.compress(x, mtime=0))]:
                encoded = compress(content) if ext != ".woff2" else content
                reps.append("Some(" + representation(output_name + suffix, encoded) + ")"
                                if len(encoded) < len(content) else "None")
            raw, br, gz = reps
            keys = " | ".join(map(json.dumps, paths))
            print(f'({keys}, {mode}) => Some(Asset {{ mime: "{types[ext]}", raw: {raw}, br: {br}, gz: {gz}, '
                  f'immutable: path == "{url(name)}" }}),', file=routes)
    print("_ => None } }", file=routes)
