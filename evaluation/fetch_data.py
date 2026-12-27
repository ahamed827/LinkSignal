"""Acquire pinned archive data only. The evaluation itself runs offline."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import io
import json
from pathlib import Path
import time
from urllib.request import Request, urlopen
from zipfile import ZipFile


DATA = Path(__file__).parent / "data"
ZENODO = "https://zenodo.org/api/records/23477065/files/Phishing%20dataset%20V2.0.zip/content"
ARCHIVE_SIZE = 4_476_190_126
EVALUATION_MEMBER = "Phishing dataset/url/merged_features_final.csv"
REFERENCE = "https://huggingface.co/datasets/phreshphish/phreshphish"
REVISION = "eca603e0ecd4f698f8d4d226c088659e72681239"
TREE = f"https://huggingface.co/api/datasets/phreshphish/phreshphish/tree/{REVISION}/data?limit=100"


class RangeReader(io.RawIOBase):
    """Seekable, bounded byte-range access to a publisher-hosted file."""

    def __init__(self, url: str, size: int):
        self.url = url
        self.size = size
        self.position = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        position = (0, self.position, self.size)[whence] + offset
        if position < 0:
            raise ValueError("Negative file position")
        self.position = position
        return position

    def read(self, count=-1):
        start = self.position
        end = self.size if count < 0 else min(self.size, start + count)
        if end <= start:
            return b""
        expected = f"bytes {start}-{end - 1}/{self.size}"
        headers = {"Range": f"bytes={start}-{end - 1}"}
        for attempt in range(3):
            try:
                url = self.url
                if attempt:
                    url += f"?requested_range={start}-{end - 1}&retry={attempt}"
                with urlopen(Request(url, headers=headers), timeout=35) as response:
                    if response.status != 206 or response.headers.get("Content-Range") != expected:
                        raise OSError(f"Publisher returned an unexpected range for {start}:{end}")
                    result = response.read(end - start + 1)
                if len(result) != end - start:
                    raise OSError(f"Incomplete range for {start}:{end}")
                self.position = end
                return result
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(attempt + 1)


def fetch_evaluation(directory: Path):
    with ZipFile(RangeReader(ZENODO, ARCHIVE_SIZE)) as archive:
        payload = archive.read(EVALUATION_MEMBER)
    destination = directory / "zenodo_23477065.csv"
    destination.write_bytes(payload)
    print(f"{destination}: {len(payload):,} bytes from {EVALUATION_MEMBER}", flush=True)


def read_reference_shard(entry):
    import pyarrow.parquet as parquet

    path, size = entry["path"], entry["size"]
    source = RangeReader(f"{REFERENCE}/resolve/{REVISION}/{path}", size)
    table = parquet.read_table(source, columns=["url", "label", "date"], use_threads=False)
    print(f"{path}: {len(table):,} reference rows", flush=True)
    return zip(*(table[column].to_pylist() for column in ("url", "label", "date")), strict=True)


def fetch_reference(directory: Path):
    with urlopen(TREE, timeout=35) as response:
        entries = json.load(response)
    shards = [entry for entry in entries if entry["path"].startswith("data/train-")]
    if len(shards) != 56:
        raise ValueError(f"Expected 56 train shards, found {len(shards)}")
    destination = directory / "phreshphish_public_train.csv.gz"
    temporary = destination.with_suffix(".partial")
    with gzip.open(temporary, "wt", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("url", "label", "date"))
        with ThreadPoolExecutor(max_workers=8) as pool:
            for rows in pool.map(read_reference_shard, shards):
                writer.writerows(rows)
    temporary.replace(destination)
    print(destination, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=("zenodo", "phreshphish", "all"))
    parser.add_argument("--data-dir", type=Path, default=DATA)
    args = parser.parse_args()
    args.data_dir.mkdir(parents=True, exist_ok=True)
    if args.source in ("zenodo", "all"):
        fetch_evaluation(args.data_dir)
    if args.source in ("phreshphish", "all"):
        fetch_reference(args.data_dir)


if __name__ == "__main__":
    main()
