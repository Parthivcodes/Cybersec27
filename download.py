from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen
import shutil

BASE = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/4e9edfa727f800b6f595bc2ee7420527156562b2/"
def download(name):
    stem = "Monday-WorkingHours" if name == "Monday" else "Friday-WorkingHours-" + name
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
        temp.replace(path)
    print(path, path.stat().st_size, flush=True)

if __name__ == "__main__":
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(download, ["Afternoon-DDos", "Afternoon-PortScan", "Morning", "Monday"]))
