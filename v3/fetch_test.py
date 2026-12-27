"""Download the pinned CSV mirror for the fresh external test benchmark."""

from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen


TEST_FILE = Path(__file__).parent / "data" / "hannousse_2020.csv"
TEST_URL = (
    "https://raw.githubusercontent.com/mnnsolanki/webpage-phishing-detection/"
    "733fdee3acb2062f50b6703a2e9da5ea1912d535/dataset_B_05_2020.csv"
)
TEST_SHA256 = "21093e2902e5441c86a6daf95e86e7c332046e477fdf109a579d7bd81e586d6c"


def main():
    with urlopen(TEST_URL, timeout=45) as response:
        payload = response.read(8_000_001)
    if not payload.startswith(b"url,") or len(payload) > 8_000_000:
        raise ValueError("Unexpected external benchmark payload")
    checksum = sha256(payload).hexdigest()
    if checksum != TEST_SHA256:
        raise ValueError("External benchmark checksum differs from the pinned snapshot")
    TEST_FILE.parent.mkdir(parents=True, exist_ok=True)
    TEST_FILE.write_bytes(payload)
    print(f"{TEST_FILE} SHA-256 {checksum}")


if __name__ == "__main__":
    main()
