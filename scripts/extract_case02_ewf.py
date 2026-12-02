"""Read selected forensic artifacts from EWF without a writable mount."""
import hashlib
import json
import sys
from pathlib import Path

import pyewf
import pytsk3


class EwfImage(pytsk3.Img_Info):
    def __init__(self, segment):
        self.handle = pyewf.handle()
        self.handle.open(pyewf.glob(str(segment)))
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset, size):
        self.handle.seek(offset)
        return self.handle.read(size)

    def get_size(self):
        return self.handle.get_media_size()


def directory_entries(fs, directory):
    for entry in fs.open_dir(path=directory):
        name = entry.info.name.name.decode("utf-8", errors="strict")
        if name not in {".", ".."} and entry.info.meta:
            yield name, entry


def select_files(fs, directory, suffixes=(), prefixes=(), names=()):
    for name, entry in directory_entries(fs, directory):
        if entry.info.meta.type != pytsk3.TSK_FS_META_TYPE_REG:
            continue
        lower = name.casefold()
        if lower in names or lower.endswith(suffixes) or lower.startswith(prefixes):
            yield directory.rstrip("/") + "/" + name


def collect(segment, run):
    image = EwfImage(segment)
    volume = pytsk3.Volume_Info(image)
    partitions = []
    candidates = []
    for partition in volume:
        description = partition.desc.decode("ascii", errors="replace")
        record = {"start_sector": partition.start, "sectors": partition.len,
                  "description": description}
        partitions.append(record)
        if not partition.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC:
            continue
        try:
            fs = pytsk3.FS_Info(image, offset=partition.start * volume.info.block_size)
            fs.open("/Windows/System32/config/SYSTEM")
        except OSError:
            continue
        candidates.append((fs, record))
    if len(candidates) != 1:
        raise RuntimeError(f"Expected one Windows partition, got {len(candidates)}")
    fs, windows_partition = candidates[0]
    print("Windows partition:", windows_partition, flush=True)
    raw = run / "raw"
    raw.mkdir(parents=True)
    missing, records = [], []

    def copy_selected(directory, **selection):
        try:
            names = list(select_files(fs, directory, **selection))
        except OSError as error:
            missing.append({"directory": directory, "reason": str(error)})
            return
        if not names:
            missing.append({"directory": directory, "reason": "no matching files"})
        for name in names:
            relative = Path(name.lstrip("/"))
            if any(part in {"..", "."} or "\\" in part or ":" in part for part in relative.parts):
                raise ValueError(f"Unsafe output path {name!r}")
            target = raw / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            entry = fs.open(name)
            meta = entry.info.meta
            digest = hashlib.sha256()
            with target.open("xb") as output:
                for offset in range(0, meta.size, 1024 * 1024):
                    size = min(1024 * 1024, meta.size - offset)
                    data = entry.read_random(offset, size)
                    if len(data) != size:
                        raise IOError(f"Short read for {name!r}")
                    digest.update(data)
                    output.write(data)
            records.append({"image_path": name, "bytes": meta.size, "sha256": digest.hexdigest(),
                            "inode": meta.addr})

    copy_selected("/Windows/Prefetch", suffixes=(".pf",))
    suffixes = ("", ".log", ".log1", ".log2")
    copy_selected("/Windows/System32/config",
                  names={hive + suffix for hive in ("system", "software", "sam") for suffix in suffixes})
    profiles = []
    for name, entry in directory_entries(fs, "/Users"):
        if entry.info.meta.type != pytsk3.TSK_FS_META_TYPE_DIR:
            continue
        user = f"/Users/{name}"
        profiles.append(user)
        recent = user + "/AppData/Roaming/Microsoft/Windows/Recent"
        copy_selected(recent, suffixes=(".lnk",))
        copy_selected(recent + "/AutomaticDestinations", suffixes=(".automaticdestinations-ms",))
        copy_selected(recent + "/CustomDestinations", suffixes=(".customdestinations-ms",))
        copy_selected(user, names={"ntuser.dat" + suffix for suffix in suffixes})
        copy_selected(user + "/AppData/Local/Microsoft/Windows",
                      names={"usrclass.dat" + suffix for suffix in suffixes})
    try:
        for sid, entry in directory_entries(fs, "/$Recycle.Bin"):
            if entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                copy_selected("/$Recycle.Bin/" + sid, prefixes=("$i",))
    except OSError as error:
        missing.append({"directory": "/$Recycle.Bin", "reason": str(error)})
    manifest = {"image": segment.name, "media_bytes": image.get_size(), "partitions": partitions,
                "windows_partition": windows_partition, "profiles": profiles, "missing": missing,
                "artifacts": records}
    (run / "raw-artifacts.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("Extracted", len(records), "artifacts;", len(missing), "empty or inaccessible selections")


if __name__ == "__main__":
    collect(Path(sys.argv[1]), Path(sys.argv[2]))
