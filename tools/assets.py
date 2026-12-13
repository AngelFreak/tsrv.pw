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
for name in ("blog", "compliance"):
    # Share the main navigation, footer and local font across static pages.
    home = files["index.html"].decode()
    head, rest = home.split('<main id="top">')
    footer = rest.split("</main>")[1]
    title, description, body = files[name + ".html"].decode().split("\n", 2)
    head = head.replace(home.split("<title>")[1].split("</title>")[0], title)
    head = head.replace(home.split('name="description" content="')[1].split('"')[0], description)
    head = head.replace('href="https://tsrv.pw/"', f'href="https://tsrv.pw/{name}/"')
    head = head.replace('href="#', 'href="/#').replace('<script defer src="/coast.js"></script>', '')
    head = head.replace(f'href="/{name}/"', f'aria-current="page" href="/{name}/"')
    files[name + ".html"] = (head + '<main id="top" class="journal">' + body + '</main>' + footer).encode()

for page in ("index.html", "compliance.html", "blog.html"):
    for asset in ["style.css","sans.woff2","icon.svg","coast.js"]:
        files[page] = files[page].replace(("/"+asset).encode(),url(asset).encode())

def representation(name, data):
    (out / name).write_bytes(data)
    return f'Variant {{ data: include_bytes!("{name}"), etag: "\\"{digest(data)}\\"" }}'


with (out / "routes.rs").open("w") as routes:
    print("fn lookup(path: &str) -> Option<Asset> { match path {", file=routes)
    for name, data in files.items():
        ext = Path(name).suffix
        paths = ["/" + name]
        if name == "index.html":
            paths.append("/")
        elif ext == ".html":
            paths.extend(["/" + name[:-5], "/" + name[:-5] + "/"])
        elif ext != ".txt":
            paths.append(url(name))
        variants = [representation(name, data)]
        for suffix, compress in [(".br", brotli.compress), (".gz", lambda x: gzip.compress(x, mtime=0))]:
            encoded = compress(data) if ext != ".woff2" else data
            variants.append("Some(" + representation(name + suffix, encoded) + ")"
                            if len(encoded) < len(data) else "None")
        raw, br, gz = variants
        keys = " | ".join(map(json.dumps, paths))
        print(f'{keys} => Some(Asset {{ mime: "{types[ext]}", raw: {raw}, br: {br}, gz: {gz}, '
              f'immutable: path == "{url(name)}" }}),', file=routes)
    print("_ => None } }", file=routes)
