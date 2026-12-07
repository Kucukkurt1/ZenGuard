"""Misafir ajan kurulum CD'sini (data/vm/tools.iso) üretir."""

from io import BytesIO
from pathlib import Path

import pycdlib

ROOT = Path(__file__).resolve().parent.parent
GUEST = ROOT / "sandbox" / "guest"
SYSMON = ROOT / "data" / "vm" / "sysmon" / "Sysmon64.exe"
OUT = ROOT / "data" / "vm" / "tools.iso"
FILES = ["install.cmd", "install.ps1", "agent.ps1", "services.ps1", "sysmon.xml", "zenwall.jpg"]


def payload(path: Path) -> bytes:
    data = path.read_bytes()
    if path.suffix == ".ps1" and not data.startswith(b"\xef\xbb\xbf"):
        data = b"\xef\xbb\xbf" + data
    if path.suffix in (".ps1", ".cmd", ".xml"):
        data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return data


def main() -> None:
    cd = pycdlib.PyCdlib()
    cd.new(joliet=3, vol_ident="ZGTOOLS")
    blobs = [(name, payload(GUEST / name)) for name in FILES]
    blobs.append(("Sysmon64.exe", SYSMON.read_bytes()))
    for index, (name, data) in enumerate(blobs):
        ext = name.rsplit(".", 1)[-1]
        iso_name = f"/F{index:05d}.{ext.upper()[:3]};1"
        joliet = "/" + name.replace("\\", "/")
        cd.add_fp(BytesIO(data), len(data), iso_name, joliet_path=joliet)
    cd.write(str(OUT))
    cd.close()
    print(OUT, OUT.stat().st_size)


if __name__ == "__main__":
    main()
