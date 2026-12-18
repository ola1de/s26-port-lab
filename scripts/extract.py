#!/usr/bin/env python3
"""Extract comparison inputs from one Samsung firmware set. Runs on GH runner.
Usage: extract.py <dev> <fw_dir> <out_dir>
fw_dir contains AP/BL/CP/CSC .tar.md5 files. out_dir gets text inputs only.
"""
import json, os, re, shutil, struct, subprocess, sys, tarfile
from pathlib import Path

DEV, FW, OUT = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
WORK = Path(f"/tmp/work-{DEV}")
OUT.mkdir(parents=True, exist_ok=True)
WORK.mkdir(parents=True, exist_ok=True)
SCRIPTS = Path(__file__).parent

def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def save(rel, text):
    p = OUT / rel; p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, errors="replace"); print("saved", rel, len(text))

def save_bytes(rel, data):
    p = OUT / rel; p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data); print("saved", rel, len(data))

def tar_members(tarpath):
    r = run(["tar", "-tf", str(tarpath)])
    return [l.strip() for l in r.stdout.splitlines() if l.strip()]

def tar_extract(tarpath, dest, members=None):
    dest.mkdir(parents=True, exist_ok=True)
    cmd = ["tar", "-xf", str(tarpath), "-C", str(dest)]
    if members: cmd += members
    run(cmd)

def lz4d(src, dest):
    run(["lz4", "-d", "-f", str(src), str(dest)])

def fs_type(img):
    r = run(["file", "-b", str(img)])
    return r.stdout.strip()

def extract_fs(img, dest):
    """Extract EROFS or ext4 image tree to dest. Returns method string."""
    dest.mkdir(parents=True, exist_ok=True)
    t = fs_type(img)
    if "EROFS" in t.upper() or img.suffix == ".img":
        r = run(["fsck.erofs", f"--extract={dest}", str(img)])
        if r.returncode == 0 and any(dest.iterdir()):
            return f"erofs ({t})"
    # ext4 via debugfs rdump
    r = run(["debugfs", "-R", f"rdump / {dest}", str(img)])
    if any(dest.iterdir()):
        return f"ext4-debugfs ({t})"
    r = run(["7z", "x", "-y", f"-o{dest}", str(img)])
    return f"7z ({t}) rc={r.returncode}"

def listing(root, relroot=""):
    lines = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        try:
            st = p.lstat()
        except OSError:
            lines.append(f"? {rel} (stat failed)"); continue
        if p.is_symlink():
            try: tgt = os.readlink(p)
            except OSError: tgt = "?"
            lines.append(f"l {st.st_size:>12} {rel} -> {tgt}")
        elif p.is_dir():
            lines.append(f"d {rel}/")
        else:
            lines.append(f"f {st.st_size:>12} {rel}")
    return "\n".join(lines) + "\n"

def copy_if(src, rel):
    if src.exists() and src.is_file():
        save_bytes(rel, src.read_bytes()); return True
    return False

# ---------- locate tars ----------
tars = {k: sorted(FW.glob(f"{k}_*.tar.md5")) for k in ("AP", "BL", "CP", "CSC", "HOME_CSC")}
save("tars.txt", "\n".join(f"{k}: {[str(x) for x in v]}" for k, v in tars.items()))

# hashes + sizes
h = run(["bash", "-c", f"cd {FW} && sha256sum *.tar.md5 && ls -l *.tar.md5"])
save("hashes.txt", h.stdout + h.stderr)
for k, v in tars.items():
    for t in v:
        r = run(["tar", "-tf", str(t)])
        save(f"tar-{k}-listing.txt", r.stdout)

# ---------- BL: sboot strings + vbmeta ----------
bl_dir = WORK / "bl"; tar_extract(tars["BL"][0], bl_dir)
for lz in bl_dir.glob("*.lz4"):
    lz4d(lz, bl_dir / lz.name[:-4])
sb = bl_dir / "sboot.bin"
if sb.exists():
    r = run(["strings", "-n", "5", str(sb)])
    hits = sorted({l for l in r.stdout.splitlines()
                   if re.search(r"unlock|oem|locked|frp|knox|warranty|other\.locked|flashing|kg state", l, re.I)})
    save("bl/sboot-unlock-strings.txt", "\n".join(hits) + "\n")
    counts = {w: len(re.findall(w, r.stdout, re.I)) for w in ("unlock", "oem_unlock", "other.locked", "warranty")}
    save("bl/sboot-string-counts.json", json.dumps(counts, indent=1))

def parse_vbmeta(path, rel):
    data = path.read_bytes()
    if data[:4] != b"AVB0":
        save(rel, f"not AVB: {data[:16]!r}"); return
    flags, ril = struct.unpack(">II", data[120:128])
    rb, = struct.unpack(">Q", data[112:120])
    rel_s = data[128:176].split(b"\x00")[0].decode(errors="replace")
    strs = [s.decode() for s in re.findall(rb"[ -~]{4,}", data)]
    save(rel, f"size={len(data)} flags={flags} rollback_index={rb} rollback_loc={ril} release={rel_s}\n"
              + "\n".join(strs) + "\n")

if (bl_dir / "vbmeta.img").exists():
    parse_vbmeta(bl_dir / "vbmeta.img", "bl/vbmeta-bl.txt")

# ---------- CSC: PIT + optics/prism ----------
csc_dir = WORK / "csc"; tar_extract(tars["CSC"][0], csc_dir)
save("csc/files.txt", listing(csc_dir))
for pit in csc_dir.glob("*.pit"):
    save_bytes(f"csc/{pit.name}", pit.read_bytes())
    # PIT parse: header 28 bytes? Samsung PIT: magic 0x12349876, then entries of 132 bytes
    data = pit.read_bytes()
    lines = [f"PIT {pit.name} size={len(data)} magic={data[:4].hex()}"]
    try:
        magic, count = struct.unpack("<II", data[:8])
        lines.append(f"magic=0x{magic:08x} count={count}")
        off = 28
        for i in range(count):
            e = data[off + i*132: off + (i+1)*132]
            if len(e) < 132: break
            binary, device, ident, attrs, upd, block_size, block_count, file_off, file_size = struct.unpack("<9I", e[:36])
            name = e[36:68].split(b"\x00")[0].decode(errors="replace")
            fname = e[68:100].split(b"\x00")[0].decode(errors="replace")
            lines.append(f"{name:24} file={fname:32} blocks={block_count} block_size={block_size} bytes={block_count*block_size}")
    except Exception as ex:
        lines.append(f"parse error: {ex}")
    save("csc/pit-parsed.txt", "\n".join(lines) + "\n")

# ---------- AP: super + boot chain ----------
ap_dir = WORK / "ap"; tar_extract(tars["AP"][0], ap_dir)
save("ap/files.txt", listing(ap_dir))
for name in ("vbmeta.img", "vbmeta_system.img", "vbmeta_vendor.img"):
    lz = ap_dir / f"{name}.lz4"
    if lz.exists():
        lz4d(lz, ap_dir / name); parse_vbmeta(ap_dir / name, f"ap/{name}.txt")

# boot / init_boot / vendor_boot
for bname in ("boot.img", "init_boot.img", "vendor_boot.img", "recovery.img"):
    lz = ap_dir / f"{bname}.lz4"
    if not lz.exists(): continue
    img = ap_dir / bname; lz4d(lz, img)
    outd = WORK / f"boot-{bname}"; outd.mkdir(exist_ok=True)
    r = run(["python3", str(SCRIPTS / "unpack_bootimg.py"), "--boot_img", str(img), "--out", str(outd)])
    save(f"boot/{bname}-info.txt", r.stdout + r.stderr)
    for f in sorted(outd.iterdir()):
        if f.name == "kernel":
            kr = run(["strings", "-n", "8", str(f)])
            kver = [l for l in kr.stdout.splitlines() if "Linux version" in l or "gcc" in l.lower()[:20]]
            save(f"boot/{bname}-kernel-strings.txt", "\n".join(kver[:20]) + f"\nkernel_size={f.stat().st_size}\n")
            # try decompress kernel (gzip/lz4/xz/zstd magic) for version string
            raw = f.read_bytes()
            for tool, args in (("gzip", ["-dc"]), ("lz4", ["-dc"]), ("xz", ["-dc"]), ("zstd", ["-dc"])):
                rr = subprocess.run([tool] + args, input=raw, capture_output=True)
                if rr.returncode == 0 and len(rr.stdout) > 100000:
                    m = re.search(rb"Linux version [^\x00]{10,200}", rr.stdout)
                    save(f"boot/{bname}-kernel-version.txt",
                         f"decompressed via {tool}, size={len(rr.stdout)}\n{(m.group(0).decode(errors='replace') if m else 'no version string')}\n")
                    break
        if "ramdisk" in f.name:
            rr = run(["bash", "-c", f"mkdir -p {outd}/rd && cd {outd}/rd && (lz4 -dc {f} 2>/dev/null || gzip -dc {f} 2>/dev/null || cat {f}) | cpio -idm --quiet 2>/dev/null; find . -name '*.ko' | sort"])
            mods = rr.stdout.strip().splitlines()
            save(f"boot/{bname}-modules.txt", f"count={len(mods)}\n" + "\n".join(mods) + "\n")

# super
super_lz4 = ap_dir / "super.img.lz4"
super_img = WORK / "super.img"
lz4d(super_lz4, super_img)
r = run(["python3", str(SCRIPTS / "lpunpack.py"), "--info", "-f", "json", str(super_img)])
save("super/lpunpack-info.json", r.stdout + ("\nSTDERR:\n" + r.stderr if r.stderr else ""))
r = run(["python3", str(SCRIPTS / "lpunpack.py"), "--info", str(super_img)])
save("super/lpunpack-info.txt", r.stdout)
lp_dir = WORK / "lp"; lp_dir.mkdir(exist_ok=True)
r = run(["python3", str(SCRIPTS / "lpunpack.py"), str(super_img), str(lp_dir)])
save("super/lpunpack-run.txt", r.stdout + r.stderr)
save("super/partitions.txt", listing(lp_dir))
super_img.unlink(missing_ok=True)

# ---------- per-partition extraction ----------
PARTS = ["system", "system_ext", "product", "vendor", "odm", "vendor_dlkm", "system_dlkm"]
for part in PARTS:
    img = lp_dir / f"{part}.img"
    if not img.exists():
        img = lp_dir / f"{part}_a.img"
    if not img.exists():
        save(f"parts/{part}/MISSING.txt", "partition image not found"); continue
    save(f"parts/{part}/image.txt", f"file={img.name} size={img.stat().st_size} type={fs_type(img)}\n")
    tree = WORK / f"tree-{part}"
    method = extract_fs(img, tree)
    save(f"parts/{part}/extract-method.txt", method + "\n")
    save(f"parts/{part}/listing.txt", listing(tree))
    # build.props anywhere shallow
    for bp in list(tree.rglob("build.prop"))[:8]:
        copy_if(bp, f"parts/{part}/props/{bp.relative_to(tree)}")
    for bp in list(tree.rglob("*.prop"))[:40]:
        if "build" in bp.name or "default" in bp.name:
            copy_if(bp, f"parts/{part}/props/{bp.relative_to(tree)}")
    # vintf
    for vdir in tree.rglob("vintf"):
        if vdir.is_dir():
            for vf in vdir.rglob("*"):
                try:
                    if vf.is_file() and vf.lstat().st_size < 2_000_000:
                        copy_if(vf, f"parts/{part}/vintf/{vf.relative_to(tree)}")
                except OSError:
                    pass
    # floating_feature
    for ff in tree.rglob("floating_feature.xml"):
        copy_if(ff, f"parts/{part}/floating_feature.xml")
    # app listings (names + apk sizes)
    app_lines = []
    for base in ("priv-app", "app"):
        for d in tree.rglob(base):
            if d.is_dir():
                for appdir in sorted(d.iterdir()):
                    apks = list(appdir.glob("*.apk")) if appdir.is_dir() else []
                    sz = sum(a.stat().st_size for a in apks)
                    app_lines.append(f"{base}/{appdir.name} apk_bytes={sz} apks={[a.name for a in apks]}")
    save(f"parts/{part}/apps.txt", "\n".join(sorted(app_lines)) + "\n")
    # lib listings (HAL relevant)
    lib_lines = []
    for libroot in tree.rglob("lib*"):
        if libroot.is_dir() and libroot.name in ("lib", "lib64"):
            for f in sorted(libroot.rglob("*")):
                if f.is_file():
                    lib_lines.append(f"{f.relative_to(tree)} {f.stat().st_size}")
    save(f"parts/{part}/libs.txt", "\n".join(sorted(lib_lines)) + "\n")
    # apex listing
    apex_lines = []
    for d in tree.rglob("apex"):
        if d.is_dir():
            for f in sorted(d.iterdir()):
                try: sz = f.lstat().st_size
                except OSError: sz = -1
                apex_lines.append(f"{f.name} {sz if f.is_file() else 'dir'}")
    save(f"parts/{part}/apex.txt", "\n".join(sorted(apex_lines)) + "\n")
    # framework jars
    fw_lines = []
    for d in tree.rglob("framework"):
        if d.is_dir():
            for f in sorted(d.rglob("*")):
                if f.is_file():
                    fw_lines.append(f"{f.relative_to(tree)} {f.stat().st_size}")
    save(f"parts/{part}/framework.txt", "\n".join(sorted(fw_lines)) + "\n")
    # SecSettings unlock strings (system/product)
    for apk in tree.rglob("SecSettings.apk"):
        tmp = WORK / f"secset-{part}"; tmp.mkdir(exist_ok=True)
        run(["unzip", "-o", "-q", str(apk), "-d", str(tmp)])
        hits = []
        for dex in sorted(tmp.glob("classes*.dex")):
            rr = run(["strings", "-n", "5", str(dex)])
            for l in rr.stdout.splitlines():
                if re.search(r"oem_unlock|OemLock|oemlock|no_oem_unlock|bootloader.*unlock|unlock.*bootloader", l, re.I):
                    hits.append(l)
        save(f"parts/{part}/secsettings-unlock-strings.txt",
             f"apk={apk.relative_to(tree)} size={apk.stat().st_size}\n" + "\n".join(sorted(set(hits))) + "\n")
    shutil.rmtree(tree, ignore_errors=True)
    img.unlink(missing_ok=True)

# ---------- CP listing ----------
if tars["CP"]:
    r = run(["tar", "-tf", str(tars["CP"][0])])
    save("cp/listing.txt", r.stdout)

save("DONE.txt", "extraction complete\n")
print("ALL DONE", DEV)
