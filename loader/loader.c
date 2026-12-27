// kgateload —— 免 python 的内核模块加载器：内嵌 6 个 KMI 的 .ko，
// 按 uname -r 自动选 KMI，现场改 vermagic（.modinfo section 可搬移），再 finit_module。
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <elf.h>
#include "ko_blobs.h"

#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef __NR_finit_module
#define __NR_finit_module 273
#endif

static int pick_kmi(const char *rel, char *out, size_t n)
{
    const char *p = strstr(rel, "android");
    int an = 0, maj = 0, min = 0;
    if (!p) return -1;
    if (sscanf(p, "android%d", &an) != 1) return -1;
    if (sscanf(rel, "%d.%d", &maj, &min) != 2) return -1;
    snprintf(out, n, "android%d-%d.%d", an, maj, min);
    return 0;
}

static size_t align8(size_t v) { return (v + 7) & ~(size_t)7; }

/* 在内存中把 .modinfo 的 vermagic 改成 release；必要时把整段内容搬到文件尾部 */
static int patch_blob(const unsigned char *src, size_t len, const char *release,
                      unsigned char **out, size_t *outlen)
{
    size_t cap = len + 65536;
    unsigned char *d = malloc(cap);
    if (!d) return -1;
    memcpy(d, src, len);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)d;
    if (memcmp(eh->e_ident, ELFMAG, 4) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64) { free(d); return -2; }
    Elf64_Shdr *sh = (Elf64_Shdr *)(d + eh->e_shoff);
    Elf64_Shdr *shs = sh + eh->e_shstrndx;
    const char *strtab = (const char *)(d + shs->sh_offset);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (strcmp(strtab + sh[i].sh_name, ".modinfo") != 0) continue;
        char *content = (char *)(d + sh[i].sh_offset);
        size_t sz = sh[i].sh_size;
        char *p = memmem(content, sz, "vermagic=", 9);
        if (!p) { free(d); return -3; }
        char *e = memchr(p, 0, content + sz - p);
        if (!e) { free(d); return -4; }
        const char *flags = "";
        char *sp = memchr(p, ' ', e - p);
        if (sp) flags = sp + 1;
        char newent[512];
        int ne = snprintf(newent, sizeof newent, "vermagic=%s %s", release, flags);
        size_t oldent = (size_t)(e - p) + 1;
        if ((size_t)ne + 1 <= oldent) {
            memcpy(p, newent, ne + 1);
            memset(p + ne + 1, 0, oldent - (size_t)ne - 1);
            *out = d; *outlen = len; return 0;
        }
        /* 变长：把 .modinfo 整个搬到文件尾，并更新 section 头 */
        size_t tail = sz - (size_t)(e - p) - 1;
        size_t nsz = (size_t)(p - content) + (size_t)ne + 1 + tail;
        nsz = align8(nsz);
        size_t cur = align8(len);
        if (cur + nsz > cap) { free(d); return -5; }
        memset(d + len, 0, cur + nsz - len);
        char *nc = (char *)(d + cur);
        memcpy(nc, content, (size_t)(p - content));
        memcpy(nc + (p - content), newent, ne + 1);
        memcpy(nc + (p - content) + ne + 1, e + 1, tail);
        sh[i].sh_offset = cur;
        sh[i].sh_size = nsz;
        *out = d; *outlen = cur + nsz; return 0;
    }
    free(d);
    return -6;
}

int main(int argc, char **argv)
{
    struct utsname uts;
    if (uname(&uts) != 0) { perror("uname"); return 1; }
    char kmi[64];
    if (pick_kmi(uts.release, kmi, sizeof kmi) != 0) { fprintf(stderr, "[-] 无法识别内核: %s\n", uts.release); return 2; }
    fprintf(stderr, "[i] uname release = %s\n[i] KMI = %s\n", uts.release, kmi);

    const struct ko_blob *b = NULL;
    for (int i = 0; ko_blobs[i].kmi; i++)
        if (strcmp(ko_blobs[i].kmi, kmi) == 0) { b = &ko_blobs[i]; break; }
    if (!b) { fprintf(stderr, "[-] 没有 %s 的模块\n", kmi); return 3; }

    unsigned char *patched = NULL; size_t plen = 0;
    int rc = patch_blob(b->data, b->len, uts.release, &patched, &plen);
    if (rc != 0) { fprintf(stderr, "[-] patch 失败 rc=%d\n", rc); return 4; }

    int fd = (int)syscall(__NR_memfd_create, "kgate", 0);
    if (fd < 0) { perror("memfd_create"); return 5; }
    if (write(fd, patched, plen) != (ssize_t)plen) { perror("write"); return 6; }
    long r = syscall(__NR_finit_module, fd, "", 0);
    if (r != 0) {
        fprintf(stderr, "[!] finit_module: %s (errno=%d)\n", strerror(errno), errno);
        close(fd);
        if (errno != EEXIST) return 7;
    }
    close(fd);
    if (access("/dev/kgate_hwreg", F_OK) == 0)
        fprintf(stderr, "[+] /dev/kgate_hwreg OK\n");
    else
        fprintf(stderr, "[!] /dev/kgate_hwreg 不存在（模块已加载但节点未出现？）\n");

    if (argc > 1 && strcmp(argv[1], "--start") == 0) {
        execl("/system/bin/sh", "sh", "/data/local/tmp/dfesp/start.sh", NULL);
        perror("execl");
    }
    return 0;
}
