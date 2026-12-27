"""Acquire and read pinned, publisher-hosted audit data without following URL records."""

from hashlib import sha256
import io
import json
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile

import pandas as pd


HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
RESULTS = HERE / "results"
ZENODO = "https://zenodo.org/api/records/24246699/files/repo_triase_url_v1.zip/content"
ARCHIVE_HASH = "628975da1f706fabb7c85075f07267a0945af7a0a2889f642150da0ae02a865b"
MELEF = (
    "https://raw.githubusercontent.com/PromptForge/melef-paper-Open-Datasets-Cybersecurity/"
    "453755866c4777f6b13623a54fc1eb2cc6dce579/results/"
)
HASHES = {
    "indonesia_dataset.csv": "1034ae875cbec1d97d4804918331f20b081fa254e825f340f2df1cd3fc936d56",
    "indonesia_legit_urls.csv": "bc4e689d649cabaeb49d9f53dbc22e5935173c1d1b3e11444b95d80c2e63add9",
    "benign_cc_test.csv": "c75f7e0e9488fe421d009fd04ff98bd385989faf9ad1cc16a92b7262bb1694c6",
    "openphish_test.txt": "8f15c58782ab3444882784f2ad27c223e4ea38c7bdff1fc4a2b6e5a703d5a06d",
    "collection_log.json": "d60ebe31d09150f88c5393cbc08ccd111bc3db4880d22d28e8156ec634789b1d",
}


def checked(contents, expected):
    if sha256(contents).hexdigest() != expected:
        raise ValueError("Publisher dataset differs from the pinned snapshot")
    return contents


def download(url, max_bytes):
    with urlopen(url, timeout=90) as response:
        contents = response.read(max_bytes + 1)
    if len(contents) > max_bytes:
        raise ValueError("Publisher archive exceeded its expected size")
    return contents


def fetch():
    DATA.mkdir(parents=True, exist_ok=True)
    for name in ("benign_cc_test.csv", "openphish_test.txt", "collection_log.json"):
        (DATA / name).write_bytes(checked(download(MELEF + name, 100_000), HASHES[name]))
    archive = checked(download(ZENODO, 25_000_000), ARCHIVE_HASH)
    with ZipFile(io.BytesIO(archive)) as source:
        for member in ("dataset.csv", "legit_urls.csv"):
            local_name = "indonesia_" + member
            contents = checked(source.read("repo/data/" + member), HASHES[local_name])
            (DATA / local_name).write_bytes(contents)


def read_recent():
    for name, expected in HASHES.items():
        checked((DATA / name).read_bytes(), expected)
    indonesia = pd.read_csv(DATA / "indonesia_dataset.csv", keep_default_na=False)
    if set(indonesia["label"]) != {0, 1}:
        raise ValueError("Unexpected Ramadhan–Adijono labels")
    indonesia = indonesia.rename(columns={"label": "target"})
    indonesia["observed"] = pd.to_datetime(indonesia["first_seen"], format="%Y-%m-%d")
    indonesia["observation_kind"] = indonesia["target"].map({0: "publisher_crawl", 1: "feed_first_seen"})

    common_crawl = pd.read_csv(DATA / "benign_cc_test.csv", dtype={"timestamp": str})
    common_crawl["target"] = 0
    common_crawl["observed"] = pd.to_datetime(common_crawl["timestamp"], format="%Y%m%d%H%M%S")
    common_crawl["source"] = "tranco_common_crawl"
    common_crawl["observation_kind"] = "archival_capture"
    log = json.loads((DATA / "collection_log.json").read_text(encoding="utf-8"))
    snapshot = pd.Timestamp(log["collected_utc"]).tz_localize(None)
    phishing = pd.DataFrame({"url": (DATA / "openphish_test.txt").read_text(encoding="utf-8").splitlines()})
    phishing = phishing.loc[phishing["url"].str.strip().ne("")].copy()
    phishing["target"] = 1
    phishing["observed"] = snapshot
    phishing["source"] = "openphish_snapshot"
    phishing["observation_kind"] = "feed_snapshot"
    columns = ["url", "target", "observed", "source", "observation_kind"]
    return {
        "ramadhan_adijono": indonesia,
        "melef_commoncrawl_openphish": pd.concat(
            [common_crawl[columns], phishing[columns]], ignore_index=True,
        ),
    }


if __name__ == "__main__":
    fetch()
