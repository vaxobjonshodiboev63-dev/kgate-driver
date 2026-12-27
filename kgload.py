#!/usr/bin/env python3
# kgload.py —— 按内核 KMI 选 ko，现场改 vermagic 再 insmod
import os, re, sys, subprocess

KMI_ALIAS = {
    "5.10": ["android12-5.10", "android13-5.10"],
    "5.15": ["android13-5.15", "android14-5.15"],
    "6.1":  ["android14-6.1"],
    "6.6":  ["android15-6.6"],
    "6.12": ["android16-6.12"],
    "6.18": ["android17-6.18"],
}

def pick_kmi(release):
    m = re.search(r"android(\d+)", release)
    branch = ".".join(release.split("-")[0].split(".")[:2])
    if m:
        cand = "android%s-%s" % (m.group(1), branch)
        if "android%s-" % m.group(1) in " ".join(KMI_ALIAS.get(branch, [])) or True:
            return cand, branch
    return None, branch

def patch_vermagic(ko, out):
    d = bytearray(open(ko, "rb").read())
    i = d.find(b"vermagic=")
    if i < 0:
        print("[!] no vermagic in", ko); return False
    j = d.find(b"\0", i)
    s = d[i+9:j].decode()
    flags = s.split(" ", 1)[1] if " " in s else ""
    rel = os.uname().release
    new = (rel + " " + flags) if flags else rel
    if len(new) > (j - (i+9)):
        print("[!] vermagic too long"); return False
    d[i+9:i+9+len(new)] = new.encode()
    for k in range(i+9+len(new), j): d[k] = 0
    open(out, "wb").write(d)
    print("[*] vermagic:", new)
    return True

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    rel = os.uname().release
    kmi, branch = pick_kmi(rel)
    names = []
    if len(sys.argv) > 1:
        names.append(sys.argv[1])
    else:
        for base in ([kmi] if kmi else []) + KMI_ALIAS.get(branch, []) + ["kgate-" + branch, "kgate_" + branch]:
            names.append("kgate-%s.ko" % base)
            names.append("%s_kgate.ko" % base)
        names.append("kgate_hwreg.ko")
    ko = None
    for n in names:
        p = os.path.join(here, n)
        if os.path.exists(p): ko = p; break
    if not ko:
        print("[!] 没有找到 %s 的 ko（%s）" % (kmi or branch, here)); return 2
    out = "/data/local/tmp/kgate_load.ko"
    if not patch_vermagic(ko, out): return 3
    r = subprocess.run(["insmod", out], capture_output=True, text=True)
    print("[*] insmod rc=%d %s %s" % (r.returncode, r.stdout.strip(), r.stderr.strip()))
    print("[*] /dev/kgate_hwreg:", os.path.exists("/dev/kgate_hwreg"))
    return 0 if r.returncode == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
