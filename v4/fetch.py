"""Acquire dated URL records from publisher archives. Never access URL destinations."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import random
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen
from zipfile import ZipFile

from evaluation.url_keys import domain_group
from url_validation import validate_url


BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
ARCHIVE = "https://data.commoncrawl.org/cc-index/collections"
RANK = "https://tranco-list.eu/download/8P8NV/1000000"
FEED_REPO = "https://api.github.com/repos/openphish/public_feed/commits"
FEED_RAW = "https://raw.githubusercontent.com/openphish/public_feed"
SEED = 20261227
PLAN = {
    "validation": {
        "crawl": "CC-MAIN-2026-47", "start": "20261112", "end": "20261119",
        "feed_dates": ("2026-11-13", "2026-11-15", "2026-11-17", "2026-11-19"),
    },
    "test": {
        "crawl": "CC-MAIN-2026-51", "start": "20261201", "end": "20261214",
        "feed_dates": ("2026-12-03", "2026-12-06", "2026-12-09", "2026-12-13"),
    },
}
AGENT = "OfflineURLClassificationResearch/4.0 (fixed archive evidence)"


def request(url, byte_range=None, timeout=35):
    headers = {"User-Agent": AGENT}
    if byte_range:
        headers["Range"] = byte_range
    for attempt in range(3):
        try:
            return urlopen(Request(url, headers=headers), timeout=timeout)
        except OSError:
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def ranked_seeds():
    with request(RANK, timeout=60) as response:
        content = response.read(30_000_001)
    if len(content) > 30_000_000:
        raise ValueError("Unexpected Tranco ranking size")
    if content.startswith(b"PK"):
        with ZipFile(io.BytesIO(content)) as archive:
            member, = [item for item in archive.namelist() if item.endswith(".csv")]
            content = archive.read(member)
    candidates = [[], [], []]
    for rank, domain in csv.reader(io.StringIO(content.decode("utf-8"))):
        number = int(rank)
        if 5_000 <= number < 50_000:
            candidates[0].append((domain, number))
        elif 50_000 <= number < 200_000:
            candidates[1].append((domain, number))
        elif 200_000 <= number < 600_000:
            candidates[2].append((domain, number))
    rng = random.Random(SEED)
    selected = {name: [] for name in PLAN}
    for stratum in candidates:
        draws = rng.sample(stratum, 480)
        selected["validation"].extend(draws[:240])
        selected["test"].extend(draws[240:])
    return selected, sha256(content).hexdigest()


def collect_feed(plan):
    rows, snapshots = [], []
    for day in plan["feed_dates"]:
        query = urlencode({"path": "feed.txt", "since": day + "T00:00:00Z",
                           "until": day + "T23:59:59Z", "per_page": 1})
        with request(f"{FEED_REPO}?{query}") as response:
            entries = json.load(response)
        entry, = entries
        revision = entry["sha"]
        observed = entry["commit"]["committer"]["date"]
        if not observed.startswith(day):
            raise ValueError("The archive returned a snapshot from a different day")
        with request(f"{FEED_RAW}/{revision}/feed.txt") as response:
            raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("Unexpected feed size")
        urls = [url for url in raw.decode("utf-8-sig").splitlines() if url.startswith(("http://", "https://"))]
        if not urls:
            raise ValueError("No feed entries were found")
        snapshots.append({"date": observed, "commit": revision, "rows": len(urls),
                          "sha256": sha256(raw).hexdigest()})
        rows.extend({"url": url, "target": 1, "observed": day,
                     "source": "openphish_publisher_snapshot", "rank": "", "snapshot": revision}
                    for url in urls)
    return rows, snapshots


def index_file(crawl):
    path = DATA / (crawl + ".cluster.cache")
    if not path.exists():
        partial = path.with_suffix(".partial")
        url = f"{ARCHIVE}/{crawl}/indexes/cluster.idx?archive=v4-index"
        with request(url, timeout=75) as response, partial.open("wb") as stream:
            if response.status != 200:
                raise OSError("The publisher did not return the complete index")
            for block in iter(lambda: response.read(1024 * 1024), b""):
                stream.write(block)
        if partial.stat().st_size < 10_000_000:
            raise OSError("The publisher index is unexpectedly small")
        partial.replace(path)
    with path.open("rb") as stream:
        lines = stream.read().splitlines()
    keys = [line.split(b"\t", 1)[0] for line in lines]
    return lines, keys


def look_up(plan, block, domains):
    name, offset, size = block
    end = offset + size - 1
    url = f"{ARCHIVE}/{plan['crawl']}/indexes/{name}"
    expected = f"bytes {offset}-{end}/"
    for target in (url, url + f"?requested_range={offset}-{end}"):
        with request(target, f"bytes={offset}-{end}") as response:
            if response.status == 206 and response.headers.get("Content-Range", "").startswith(expected):
                payload = response.read(size + 1)
                break
    else:
        raise OSError("Expected a publisher byte range")
    if len(payload) != size:
        raise OSError("Common Crawl block is incomplete")
    eligible = defaultdict(list)
    for line in gzip.decompress(payload).splitlines():
        try:
            _, timestamp, record = line.split(b" ", 2)
            day = timestamp[:8].decode("ascii")
            if not plan["start"] <= day <= plan["end"]:
                continue
            entry = json.loads(record)
            if entry.get("status") != "200" or entry.get("mime") != "text/html":
                continue
            url = entry["url"]
            host = urlsplit(url).hostname or ""
            group = domain_group(host)
            if group in domains and validate_url(url) is None:
                eligible[group].append((url, f"{day[:4]}-{day[4:6]}-{day[6:8]}"))
        except (UnicodeError, ValueError, KeyError):
            continue
    rows = []
    for domain, captures in eligible.items():
        ordered = sorted(set(captures))
        # A capture is selected without consulting model scores or its URL shape.
        chosen, date = random.Random(f"{SEED}:{plan['crawl']}:{domain}").choice(ordered)
        rows.append({"url": chosen, "target": 0, "observed": date,
                     "source": "tranco_ranked_common_crawl_html_proxy",
                     "rank": domains[domain], "snapshot": plan["crawl"]})
    return rows


def collect_crawl(plan, seeds):
    lines, keys = index_file(plan["crawl"])
    requests = defaultdict(dict)
    for domain, rank in seeds:
        base = ",".join(reversed(domain.lower().split("."))).encode("ascii")
        lo = max(0, bisect_left(keys, base) - 1)
        hi = max(lo + 1, bisect_left(keys, base + b"\xff"))
        if hi == lo + 1:
            # The entire domain range can lie inside one ZipNum block.
            chosen = lo
        else:
            chosen = random.Random(f"{SEED}:block:{domain}").randrange(lo, hi)
        _, filename, offset, size, _ = lines[chosen].split(b"\t")
        requests[(filename.decode("ascii"), int(offset), int(size))][domain] = rank
    del lines, keys
    rows, unavailable = [], 0
    with ThreadPoolExecutor(max_workers=6) as pool:
        def get(item):
            block, domains = item
            try:
                return look_up(plan, block, domains)
            except OSError:
                return None
        for result in pool.map(get, requests.items()):
            if result is None:
                unavailable += 1
            else:
                rows.extend(result)
    return rows, {"seeds": len(seeds), "blocks": len(requests),
                  "unavailable_blocks": unavailable, "captures": len(rows)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("window", choices=(*PLAN, "all"))
    args = parser.parse_args()
    DATA.mkdir(parents=True, exist_ok=True)
    selections, rank_hash = ranked_seeds()
    for name, plan in PLAN.items():
        if args.window not in (name, "all"):
            continue
        positives, snapshots = collect_feed(plan)
        print(name, len(positives), "archived feed rows", flush=True)
        negatives, crawl_summary = collect_crawl(plan, selections[name])
        if len(negatives) < 100:
            raise ValueError(f"Insufficient dated HTML captures for {name}: {crawl_summary}")
        path = DATA / (name + "_published.csv")
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, ("url", "target", "observed", "source", "rank", "snapshot"))
            writer.writeheader()
            writer.writerows(negatives + positives)
        metadata = {"window": plan, "tranco_list": "8P8NV", "tranco_csv_sha256": rank_hash,
                    "crawl": crawl_summary, "feed_snapshots": snapshots,
                    "snapshot_sha256": sha256(path.read_bytes()).hexdigest()}
        (DATA / (name + "_provenance.json")).write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        print(name, crawl_summary, flush=True)


if __name__ == "__main__":
    main()
