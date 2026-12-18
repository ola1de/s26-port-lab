#!/usr/bin/env python3
"""APK inventory for sideload analysis. Usage: apk_inventory.py <dev> <fw_dir> <out_dir>
Re-extracts super partitions' APKs from AP tar and dumps manifest facts via androguard.
"""
import json, subprocess, sys
from pathlib import Path

DEV, FW, OUT = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
WORK = Path(f"/tmp/apkinv-{DEV}"); WORK.mkdir(parents=True, exist_ok=True)
SCRIPTS = Path(__file__).parent

def run(cmd):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, capture_output=True, text=True)

ap = sorted(FW.glob("AP_*.tar.md5"))[0]
ap_dir = WORK / "ap"; ap_dir.mkdir(exist_ok=True)
run(["tar", "-xf", str(ap), "-C", str(ap_dir), "super.img.lz4"])
run(["lz4", "-d", "-f", str(ap_dir / "super.img.lz4"), str(WORK / "super.img")])
lp = WORK / "lp"; lp.mkdir(exist_ok=True)
run(["python3", str(SCRIPTS / "lpunpack.py"), str(WORK / "super.img"), str(lp)])
(WORK / "super.img").unlink(missing_ok=True)

from androguard.core.apk import APK

results = []
for part in ("system", "system_ext", "product"):
    img = lp / f"{part}.img"
    if not img.exists():
        img = lp / f"{part}_a.img"
    if not img.exists():
        continue
    tree = WORK / f"tree-{part}"; tree.mkdir(exist_ok=True)
    r = run(["file", "-b", str(img)])
    print(f"{part} img type: {r.stdout.strip()} size={img.stat().st_size}")
    r = run(["fsck.erofs", f"--extract={tree}", str(img)])
    print(f"fsck.erofs rc={r.returncode} err={r.stderr[-500:]}")
    if not any(tree.iterdir()):
        r = run(["debugfs", "-R", f"rdump / {tree}", str(img)])
        print(f"debugfs rc={r.returncode} err={r.stderr[-500:]}")
    print(f"{part} tree entries: {sum(1 for _ in tree.rglob('*'))}")
    apks = sorted(tree.rglob("*.apk"))
    print(f"{part}: {len(apks)} apks")
    for apk_path in apks:
        rel = str(apk_path.relative_to(tree))
        entry = {"partition": part, "path": rel, "size": apk_path.stat().st_size}
        try:
            a = APK(str(apk_path))
            entry["package"] = a.get_package()
            entry["version_code"] = a.get_androidversion_code()
            entry["version_name"] = a.get_androidversion_name()
            entry["min_sdk"] = a.get_min_sdk_version()
            entry["target_sdk"] = a.get_target_sdk_version()
            entry["shared_user_id"] = a.get_attribute_value("manifest", "sharedUserId")
            meta = {}
            try:
                for m in a.get_meta_data() or []:
                    pass
            except Exception:
                pass
            # meta-data via manifest xml
            try:
                xml = a.get_android_manifest_xml()
                ns = "{http://schemas.android.com/apk/res/android}"
                for md in xml.iter("meta-data"):
                    name = md.get(f"{ns}name") or ""
                    val = md.get(f"{ns}value") or md.get(f"{ns}resource") or ""
                    if any(k in name.lower() for k in ("model", "device", "feature", "samsung", "dex", "knox", "version")):
                        meta[name] = val
                uses = []
                for uf in xml.iter("uses-feature"):
                    uses.append(uf.get(f"{ns}name") or "")
                entry["uses_features"] = sorted(set(uses))
                perms = a.get_permissions() or []
                entry["privileged_perms"] = sorted([p for p in perms if "signature" in p.lower() or p.startswith("com.samsung")])[:20]
                entry["perm_count"] = len(perms)
            except Exception as e:
                entry["manifest_error"] = str(e)[:200]
            entry["meta_data_hints"] = meta
            entry["is_platform_signed_hint"] = bool(entry.get("shared_user_id"))
        except Exception as e:
            entry["error"] = str(e)[:300]
        results.append(entry)
    # free space
    subprocess.run(["rm", "-rf", str(tree)])
    img.unlink(missing_ok=True)

out = OUT / "apk-inventory.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(results, indent=1))
print(f"wrote {out} entries={len(results)}")
