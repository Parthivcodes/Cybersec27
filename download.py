from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen
import shutil
import hashlib

BASE = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/4e9edfa727f800b6f595bc2ee7420527156562b2/"
CHECKSUMS = {
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv": "6ff1580f5f81c0ae28a26f7631721018577f5f7c5e0feac28b795fcfe7b411ee",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv": "ca1824c51bfbb7b3c72290a11be04366ba8815878c6a1cc5c44cb1cee269e99b",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv": "53a41c24d570ea83b7ac55b2e94df94e7a8216aeb80a2af0246b6bc8bb543000",
    "Monday-WorkingHours.pcap_ISCX.csv": "852c4beb34eda186f32561fa79df7a0747e92e1a6535b01270820dd9ffe17f34",
    "Wednesday-workingHours.pcap_ISCX.csv": "893c27dc968bf7a8adef1689f90be55ca4a4dc3088fb63d6ff247ac56856df2a"
}


def download(name):
    stem = {"Monday": "Monday-WorkingHours", "Wednesday": "Wednesday-workingHours"}.get(name, "Friday-WorkingHours-" + name)
    path = Path(__file__).with_name("data") / (stem + ".pcap_ISCX.csv")
    path.parent.mkdir(exist_ok=True)
    with urlopen(BASE + path.name, timeout=90) as response:
        header = response.readline(8192)
        if b"Flow Duration" not in header or b"Label" not in header:
            raise ValueError("Unexpected dataset format")
        temp = path.with_suffix(".part")
        with temp.open("wb") as output:
            output.write(header)
            shutil.copyfileobj(response, output)
        if response.length:
            raise IOError("Incomplete download")
        with temp.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != CHECKSUMS[path.name]:
                raise IOError(f"Checksum mismatch for {path.name}")
        temp.replace(path)
    print(path, path.stat().st_size, flush=True)

if __name__ == "__main__":
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(download, ["Afternoon-DDos", "Afternoon-PortScan", "Morning", "Monday", "Wednesday"]))
