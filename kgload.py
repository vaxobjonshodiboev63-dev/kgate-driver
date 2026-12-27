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
    """把 .modinfo 的 vermagic 改成当前 uname -r。
    字符串长度可能变长 —— 那就把整个 .modinfo 搬到文件末尾并改 section 头。"""
    import struct
    d = bytearray(open(ko, "rb").read())
    i = d.find(b"vermagic=")
    if i < 0:
        print("[!] no vermagic in", ko); return False
    j = d.find(b"\0", i)
    s = d[i+9:j].decode()
    flags = s.split(" ", 1)[1] if " " in s else ""
    rel = os.uname().release
    new = (rel + " " + flags) if flags else rel
    old_entry = bytes(d[i:j+1])
    new_entry = b"vermagic=" + new.encode() + b"\0"
    print("[*] vermagic:", new)

    if len(new_entry) <= len(old_entry):
        d[i:i+len(new_entry)] = new_entry
        d[i+len(new_entry):j+1] = b"\0" * (len(old_entry) - len(new_entry))
        open(out, "wb").write(d)
        return True

    # 需要变长：搬 section
    e_shoff = struct.unpack_from("<Q", d, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", d, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", d, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", d, 0x3E)[0]
    for idx in range(e_shnum):
        base = e_shoff + idx * e_shentsize
        noff = struct.unpack_from("<I", d, base)[0]
        shstr_off = struct.unpack_from("<Q", d, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
        shstr_sz = struct.unpack_from("<Q", d, e_shoff + e_shstrndx * e_shentsize + 0x20)[0]
        shstr = bytes(d[shstr_off:shstr_off+shstr_sz])
        end = shstr.find(b"\0", noff)
        name = shstr[noff:end].decode("utf-8", "replace")
        if name != ".modinfo":
            continue
        sec_off = struct.unpack_from("<Q", d, base + 0x18)[0]
        sec_size = struct.unpack_from("<Q", d, base + 0x20)[0]
        content = bytes(d[sec_off:sec_off+sec_size])
        if old_entry not in content:
            print("[!] vermagic entry not in .modinfo"); return False
        ncontent = content.replace(old_entry, new_entry, 1)
        # 8 字节对齐
        pad = (8 - len(ncontent) % 8) % 8
        ncontent += b"\0" * pad
        while len(d) % 8: d.append(0)
        new_off = len(d)
        d += ncontent
        struct.pack_into("<Q", d, base + 0x18, new_off)   # sh_offset
        struct.pack_into("<Q", d, base + 0x20, len(ncontent))  # sh_size
        open(out, "wb").write(d)
        print("[*] .modinfo relocated -> 0x%x (%d bytes)" % (new_off, len(ncontent)))
        return True
    print("[!] .modinfo section not found"); return False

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
