# Host-side downloader for Microsoft Update Catalog MSU packages.
# Usage:
#   python catalog_download.py <KB-number> <outdir> [search-extras]
#     e.g. python catalog_download.py 5135566 Downloads/
#
# Flow: search catalog by KB id -> pick result row matching the arch/product
# keywords -> resolve the DownloadDialog payload -> fetch the first .msu link ->
# record size + sha256 + source URL next to the file.
#
# Requires internet access from the machine running it. Standard library only.

import base64
import hashlib
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

CATALOG_SEARCH = "https://www.catalog.update.microsoft.com/Search.aspx?q="
CATALOG_DIALOG = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"
USER_AGENT = "Windows Update Agent"

ARCH_TOKENS = {
    "x64": ["x64", "amd64", "windows11.0-x64"],
    "arm64": ["arm64"],
    "x86": ["x86", "i386"],
}


def http(url, data=None, headers=None, timeout=60.0):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def search(kb):
    html = http(CATALOG_SEARCH + urllib.parse.quote("KB%s" % kb)).decode("utf-8", "replace")
    # each result row: <a id='<uuid>_link' href="javascript:void(0);"
    #   onclick='goToDetails("<uuid>");' class="contentTextItemSpacerNoBreakLink">  \n title \n</a>
    # the uuid also appears in the anchor id attribute with a _link suffix
    rowrx = re.compile(
        r"<a[^>]*(?:id=['\"]([0-9a-fA-F-]{36})_link['\"]|goToDetails\(.([0-9a-fA-F-]{36}).\))[\s\S]*?>\s*([\s\S]*?)\s*</a>",
        re.IGNORECASE)
    titles = re.findall(
        r"<a[^>]*contentTextItemSpacerNoBreakLink[^>]*>[\s\n]*(.*?)[\s\n]*</a>", html, re.IGNORECASE | re.DOTALL)

    def clean(title):
        return re.sub(r"\s+", " ", re.sub("<[^>]+>", "", title)).strip()

    rows = []
    for uuid, tid, title in rowrx.findall(html):
        if not uuid:
            uuid = tid
        rows.append({"title": clean(title), "update_id": uuid})
    if not rows:
        combined = re.findall(
            r"<a[^>]*id=['\"]([0-9a-fA-F-]{36})_link['\"][^>]*>\s*(.*?)\s*</a>", html, re.IGNORECASE | re.DOTALL)
        rows = [{"update_id": uid, "title": clean(t)} for uid, t in combined]
    return rows


def resolve_urls(update_id):
    payload = {"size": 1, "updateID": update_id, "uidInfo": update_id, "updateName": ""}
    body = ("updateIDs=%s" % urllib.parse.quote(json.dumps([payload]))).encode("ascii")
    html = http(CATALOG_DIALOG, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}).decode("utf-8", "replace")
    urls = re.findall(r"https?://[^\s\"'<>]+(?:msu|cab|exe)[^\s\"'<>]*", html, re.IGNORECASE)
    # de-html-escape and dedupe preserving order
    seen = []
    for u in urls:
        u = u.replace("&amp;", "&")
        if u not in seen:
            seen.append(u)
    return seen


def pick(rows, keywords):
    for row in rows:
        title = row["title"].lower()
        if all(k.lower() in title for k in keywords):
            return row
    return None


def download(url, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    size = 0
    hash_obj = hashlib.sha256()
    chunks = 0
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=120) as resp:
                with open(tmp, "wb") as fh:
                    while True:
                        block = resp.read(1024 * 512)
                        if not block:
                            break
                        fh.write(block)
                        size += len(block)
                        hash_obj.update(block)
                        chunks += 1
                        if chunks % 200 == 0:
                            print("downloaded-mb=%.1f" % (size / 1048576.0), flush=True)
            tmp.rename(dest)
            return size, hash_obj.hexdigest()
        except Exception as error:
            print("retry-attempt=%d error=%s" % (attempt + 1, error), flush=True)
            time.sleep(5 * (attempt + 1))
    raise RuntimeError("download failed after retries: %s" % url)


def main(argv):
    if len(argv) not in (3, 4):
        print("Usage: %s <outdir> url <file-url>" % argv[0])
        print("       %s <outdir> search <KB-number>[:<arch>]" % argv[0])
        return 2
    outdir = Path(argv[1])
    mode = argv[2]

    if mode == "url":
        url = argv[3]
        filename = urllib.parse.urlparse(url).path.split("/")[-1]
        dest = outdir / filename
        size, sha = download(url, dest)
        meta = {"kb": "manual", "title": "", "update_id": "", "url": url,
                "file": str(dest), "size": size, "sha256": sha}
        (outdir / (filename + ".meta.json")).write_text(json.dumps(meta, indent=2))
        print("done file=%s size=%d sha256=%s" % (dest, size, sha), flush=True)
        return 0

    kb = argv[3].lstrip("KBkb").split(":")[0]
    arch = argv[3].split(":")[1] if ":" in argv[3] else "x64"
    tokens = ARCH_TOKENS.get(arch, ARCH_TOKENS["x64"])

    print("catalog-search=KB%s" % kb, flush=True)
    rows = search(kb)
    print("results=%d" % len(rows), flush=True)
    for row in rows:
        print("row: %s [%s]" % (row["title"], row["update_id"]), flush=True)

    candidates = [row for row in rows if any(t in row["title"].lower() for t in tokens)]
    print("arch-matches=%d arch=%s" % (len(candidates), arch), flush=True)
    if not candidates:
        print("no-result-matching-arch - use 'url' mode with a link resolved from the", flush=True)
        print("catalog dialog in a browser, then re-run for hashing/recording", flush=True)
        return 1

    errors = []
    for row in candidates:
        print("resolving: %s" % row["title"], flush=True)
        urls = resolve_urls(row["update_id"])
        msu_urls = [u for u in urls if u.lower().endswith(".msu")]
        if not msu_urls:
            errors.append("no-msu-link for %s" % row["title"])
            continue
        url = msu_urls[0]
        filename = urllib.parse.urlparse(url).path.split("/")[-1]
        dest = outdir / filename
        size, sha = download(url, dest)
        meta = {"kb": "KB" + kb, "title": row["title"], "update_id": row["update_id"],
                "url": url, "file": str(dest), "size": size, "sha256": sha}
        (outdir / (filename + ".meta.json")).write_text(json.dumps(meta, indent=2))
        print("done file=%s size=%d sha256=%s" % (dest, size, sha), flush=True)
        return 0
    for e in errors:
        print("resolve-failed: %s" % e, flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
