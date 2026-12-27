#!/usr/bin/env python3
# 把 6 个 KMI 的 .ko 生成 ko_blobs.h（供 loader.c 内嵌编译）
import os, glob, sys
D = os.path.dirname(os.path.abspath(__file__))
kos = sorted(glob.glob(os.path.join(D, "..", "ko", "kgate-*.ko")) + glob.glob(os.path.join(D, "kgate-*.ko")))
out = ["#ifndef KO_BLOBS_H\n#define KO_BLOBS_H\n"]
rows = []
for p in kos:
    bn = os.path.basename(p)
    kmi = bn[len("kgate-"):-3]
    arr = "ko_" + kmi.replace("-", "_").replace(".", "_")
    d = open(p, "rb").read()
    out.append("static const unsigned char %s[] = {\n" % arr)
    for i in range(0, len(d), 24):
        out.append(",".join(str(b) for b in d[i:i+24]) + ",\n")
    out.append("};\n")
    rows.append((kmi, arr))
out.append("struct ko_blob { const char *kmi; const unsigned char *data; unsigned len; };\n")
out.append("static const struct ko_blob ko_blobs[] = {\n")
for kmi, arr in rows:
    out.append('  {"%s", %s, sizeof(%s)},\n' % (kmi, arr, arr))
out.append("  {0,0,0}\n};\n#endif\n")
open(os.path.join(D, "ko_blobs.h"), "w").write("".join(out))
print("wrote ko_blobs.h with", len(rows), "modules")
