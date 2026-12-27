# kgate 多 KMI 内核模块构建包

把本目录推到 GitHub（pus 或 workflow_dispatch）→ Actions 用 DDK 容器按 KMI 矩阵编译：
android12-5.10 / android13-5.15 / android14-6.1 / android15-6.6 / android16-6.12 / android17-6.18

产物：`kgate-<kmi>.ko` + `.sha256`，打成 zip 后发布到 Release。
加载器 `kgload.py`：按 `uname -r` 取 `androidNN-<分支>` → 改 vermagic 为当前 release → insmod。
本机 6.1.75 已验证：用 6.1.118 源码树编译的原 .ko 改 vermagic 后 insmod 成功。
