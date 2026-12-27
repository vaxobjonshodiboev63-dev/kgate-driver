// SPDX-License-Identifier: GPL-2.0
// kgate_hwreg v16 —— 在 v10 基础上修复（2026-12-23）
//  1) 单步不再劫持 debug_fault_info[1]，改用内核自己的 TIF_SINGLESTEP +
//     register_user_step_hook：MDSCR_EL1.SS 由内核 exit 路径设置，线程
//     被抢占/迁移后新 CPU 也会重装，单步完再重装两个断点槽。
//  2) tgid 不匹配时先不改任何硬件状态，直接走原 breakpoint handler。
//  3) 去掉每 CPU 每 jiffy 的 timer 重装（重启风险源 + p_jiffies 未判空）。
//  4) 藏模块的 list/kobject 操作加 module_mutex。
//  5) STAT/DIAG/TEST/DIAGALL 用实际 sz 做边界检查。
//  6) 增加 user_mode(regs) 检查。
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/spinlock.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/kobject.h>
#include <linux/list.h>
#include <linux/smp.h>
#include <linux/atomic.h>
#include <asm/ptrace.h>
#include <asm/sysreg.h>
#include <asm/debug-monitors.h>
#include <asm/hw_breakpoint.h>
#include <linux/skbuff.h>
#include <linux/udp.h>
#include <linux/ip.h>
#include <linux/if_ether.h>
#include <linux/vmalloc.h>
#include <linux/percpu.h>
#include <linux/ktime.h>
#include <linux/cpumask.h>
#include <linux/uidgid.h>
#include <net/sock.h>

static long k_cfu(void *to, const void __user *from, unsigned long n)
{
	return __arch_copy_from_user(to, from, n);
}

static long k_ctu(void __user *to, const void *from, unsigned long n)
{
	return __arch_copy_to_user(to, from, n);
}

static void raw_list_del(struct list_head *e)
{
	e->prev->next = e->next;
	e->next->prev = e->prev;
	e->next = e;
	e->prev = e;
}

static void raw_list_add(struct list_head *n, struct list_head *head)
{
	n->next = head->next;
	n->prev = head;
	head->next->prev = n;
	head->next = n;
}

#define DEVNAME "msm_ipcm"
#define SLOT_KEY 5
#define SLOT_RET 4
#define CTRL_EXEC 0x1E5UL
#define MAX_HITS 256
#define MAX_COPY 2048
#define MAX_PEND 16
#define MAX_STEP 16

typedef int (*dbg_fn_t)(unsigned long, unsigned long, struct pt_regs *);

struct fault_info {
	dbg_fn_t fn;
	int sig;
	int code;
	const char *name;
};


/* ---- 跨内核版本兼容 ---- */
#ifndef DBG_MDSCR_MDE
#define DBG_MDSCR_MDE MDSCR_EL1_MDE
#endif
#ifndef DBG_MDSCR_SS
#define DBG_MDSCR_SS MDSCR_EL1_SS
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
/* 6.13 起 arm64 移除了 register_user_step_hook / struct step_hook 公开 API */
struct step_hook { int (*fn)(struct pt_regs *regs, unsigned long esr); };
#define KG_NO_STEP_HOOK 1
#endif
/* struct step_hook、DBG_HOOK_HANDLED/ERROR 都由 asm/debug-monitors.h 提供 */

struct kg_pend {
	u32 valid;
	u32 tid;
	u32 len;
	u32 pad;
	u64 buf;
};

struct kg_hit {
	u64 seq;
	u32 kind;
	u32 tid;
	u32 len;
	u32 copy;
	u64 pc;
	u64 x0, x1, x9, x10, x11, x30, sp;
	u8 data[MAX_COPY];
};

struct kg_stat {
	u64 total, keys, plains, seq;
	u64 key_site, ret_site;
	u32 armed, tgid;
	u32 pad;
};

/* 正在等单步的线程，用于 step hook 识别是不是我们的单步（按 task 指针匹配） */
struct kg_step {
	u32 valid;
	u32 pad;
	struct task_struct *task;
};

static unsigned long (*p_lookup)(const char *);
static int (*p_arvm)(struct mm_struct *, unsigned long, void *, int, unsigned int);
static int (*p_smp_call)(void (*)(void *), void *, int);
static struct pid *(*p_find_get_pid)(pid_t);
static struct task_struct *(*p_get_pid_task)(struct pid *, enum pid_type);
static struct mm_struct *(*p_get_task_mm)(struct task_struct *);
static void (*p_put_task_struct)(struct task_struct *);
static void (*p_mmput)(struct mm_struct *);
static void (*p_put_pid)(struct pid *);
static void (*p_kobject_del)(struct kobject *);
static int (*p_kobject_add)(struct kobject *, struct kobject *, const char *, ...);
static long (*p_cfu_nf)(void *, const void __user *, size_t);

/* 单步走内核机制需要的符号（都是 kallsyms 找到的，不走符号重定位） */
static void (*p_enable_ss)(struct task_struct *);
static void (*p_disable_ss)(struct task_struct *);
static void (*p_reg_step_hook)(struct step_hook *);
static void (*p_unreg_step_hook)(struct step_hook *);

/* 藏模块用 */
static void (*p_mutex_lock)(struct mutex *);
static void (*p_mutex_unlock)(struct mutex *);
static struct mutex *p_module_mutex;

static struct fault_info *g_dfi;
static dbg_fn_t g_orig_bp;
static struct step_hook g_step_hook;

static pid_t g_tgid;
static u64 g_key_site, g_ret_site;
static int g_armed;

static DEFINE_SPINLOCK(g_lock);
static struct kg_pend g_pend[MAX_PEND];
static struct kg_hit g_hits[MAX_HITS];
static struct kg_hit g_stage[16];
static struct kg_step g_steps[MAX_STEP];
static u64 g_seq, g_total, g_keys, g_plains;
static u8 g_kbuf[65536];

static struct list_head *g_prev;
static struct kobject *g_parent;
static int g_hidden;
static int g_unlinked;

static u64 dbg_rd(int which, int n)
{
#define RDV(m, w) ((w) == 0 ? read_sysreg_s(sys_reg(2, 0, 0, m, 4)) : \
                    read_sysreg_s(sys_reg(2, 0, 0, m, 5)))
	switch (n) {
	case 0: return RDV(0, which);
	case 1: return RDV(1, which);
	case 2: return RDV(2, which);
	case 3: return RDV(3, which);
	case 4: return RDV(4, which);
	case 5: return RDV(5, which);
	default: return 0;
	}
#undef RDV
}

static void dbg_wr(int which, int n, u64 val)
{
#define WRV(m, w) do { \
	if ((w) == 0) write_sysreg_s(val, sys_reg(2, 0, 0, m, 4)); \
	else write_sysreg_s(val, sys_reg(2, 0, 0, m, 5)); \
} while (0)
	switch (n) {
	case 0: WRV(0, which); break;
	case 1: WRV(1, which); break;
	case 2: WRV(2, which); break;
	case 3: WRV(3, which); break;
	case 4: WRV(4, which); break;
	case 5: WRV(5, which); break;
	default: break;
	}
	isb();
#undef WRV
}

static void mde_on(void)
{
	u64 v = read_sysreg(mdscr_el1);

	if (!(v & DBG_MDSCR_MDE)) {
		write_sysreg(v | DBG_MDSCR_MDE, mdscr_el1);
		isb();
	}
}

static void rearm_local(void)
{
	if (!g_armed)
		return;
	if (g_key_site) {
		dbg_wr(0, SLOT_KEY, g_key_site & ~3UL);
		dbg_wr(1, SLOT_KEY, CTRL_EXEC);
	}
	if (g_ret_site) {
		dbg_wr(0, SLOT_RET, g_ret_site & ~3UL);
		dbg_wr(1, SLOT_RET, CTRL_EXEC);
	}
	mde_on();
}

static void arm_cpu(void *arg)
{
	rearm_local();
}

static void disarm_cpu(void *arg)
{
	dbg_wr(1, SLOT_KEY, 0);
	dbg_wr(0, SLOT_KEY, 0);
	dbg_wr(1, SLOT_RET, 0);
	dbg_wr(0, SLOT_RET, 0);
}

static struct kg_pend *pend_get(u32 tid, int create)
{
	int i;

	for (i = 0; i < MAX_PEND; i++)
		if (g_pend[i].valid && g_pend[i].tid == tid)
			return &g_pend[i];
	if (!create)
		return NULL;
	for (i = 0; i < MAX_PEND; i++) {
		if (!g_pend[i].valid) {
			g_pend[i].valid = 1;
			g_pend[i].tid = tid;
			g_pend[i].len = 0;
			g_pend[i].buf = 0;
			return &g_pend[i];
		}
	}
	return NULL;
}

/* 调用时需持有 g_lock；表满时轮转顶掉最旧一项，保证当前线程一定被记录 */
static unsigned int g_step_rr;

static void step_add(struct task_struct *task)
{
	int i, free = -1;

	for (i = 0; i < MAX_STEP; i++) {
		if (g_steps[i].valid && g_steps[i].task == task)
			return;
		if (!g_steps[i].valid && free < 0)
			free = i;
	}
	if (free < 0) {
		free = (int)(g_step_rr++ % MAX_STEP);
	}
	g_steps[free].valid = 1;
	g_steps[free].task = task;
}

/* 调用时需持有 g_lock */
static int step_take(struct task_struct *task)
{
	int i;

	for (i = 0; i < MAX_STEP; i++) {
		if (g_steps[i].valid && g_steps[i].task == task) {
			g_steps[i].valid = 0;
			return 1;
		}
	}
	return 0;
}

static void copy_hit(struct kg_hit *dst, const struct kg_hit *src)
{
	const u64 *s = (const u64 *)src;
	u64 *d = (u64 *)dst;
	int i;

	for (i = 0; i < (int)(sizeof(struct kg_hit) / 8); i++)
		d[i] = s[i];
}

static void fill_regs(struct kg_hit *h, struct pt_regs *regs)
{
	h->pc = regs->pc;
	h->x0 = regs->regs[0];
	h->x1 = regs->regs[1];
	h->x9 = regs->regs[9];
	h->x10 = regs->regs[10];
	h->x11 = regs->regs[11];
	h->x30 = regs->regs[30];
	h->sp = regs->sp;
}

/*
 * 单步异常（user_step_hook 回调）。内核已经处理过 MDSCR.SS / TIF 标志，
 * 这里只负责：确认是我们的线程 -> 重装本 CPU 的两个断点槽 -> 退出单步。
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0)
static int __maybe_unused kg_step_fn(struct pt_regs *regs, unsigned int esr)
#else
static int __maybe_unused kg_step_fn(struct pt_regs *regs, unsigned long esr)
#endif
{
	unsigned long flags;
	int mine;

	spin_lock_irqsave(&g_lock, flags);
	mine = step_take(current);
	spin_unlock_irqrestore(&g_lock, flags);
	if (!mine)
		return DBG_HOOK_ERROR;

	rearm_local();
	if (p_disable_ss)
		p_disable_ss(current);
	return DBG_HOOK_HANDLED;
}

static int kg_bp_handler(unsigned long unused, unsigned long esr,
			 struct pt_regs *regs)
{
	u64 pc = regs->pc & ~3UL;
	unsigned long flags;
	int slot = -1;
	pid_t tid, tgid;

	if (!user_mode(regs))
		goto orig;
	if (g_key_site && pc == (g_key_site & ~3UL))
		slot = SLOT_KEY;
	else if (g_ret_site && pc == (g_ret_site & ~3UL))
		slot = SLOT_RET;
	if (slot < 0)
		goto orig;

	tid = task_pid_nr(current);
	tgid = task_tgid_nr(current);
	if (!g_armed || (g_tgid && tgid != g_tgid)) {
		/*
		 * 残留的按线程断点：上一轮 arm 留下的 debug 寄存器在任务被
		 * 换出时被保存，disarm 时没运行在该 CPU 上就清不到；等它再
		 * 被调度时命中，若走 orig 会被内核按未处理断点发 SIGTRAP
		 * （18:00 那次 libUE4+0x112d49a8 的崩溃就是它）。这里直接
		 * 清掉该槽并吞掉异常，指令正常重试。
		 */
		dbg_wr(1, slot, 0);
		dbg_wr(0, slot, 0);
		return DBG_HOOK_HANDLED;
	}

	/*
	 * 先只关这一槽，记下 key 数据，再交给内核的 single-step 机制。
	 * 内核退出路径会依据 TIF_SINGLESTEP 去置 MDSCR_EL1.SS，单步异常
	 * 回来时 kg_step_fn 会重装两个槽。
	 */
	dbg_wr(1, slot, 0);

	spin_lock_irqsave(&g_lock, flags);
	{
		struct kg_hit *h = &g_hits[g_seq % MAX_HITS];

		h->seq = g_seq;
		g_seq++;
		g_total++;
		fill_regs(h, regs);
		h->tid = (u32)tid;
		if (slot == SLOT_KEY) {
			u32 kw[4];
			struct kg_pend *p;
			int i;

			h->kind = 1;
			kw[0] = (u32)regs->regs[1];
			kw[1] = (u32)regs->regs[10];
			kw[2] = (u32)regs->regs[9];
			kw[3] = (u32)regs->regs[11];
			for (i = 0; i < 16; i++)
				h->data[i] = ((u8 *)kw)[i];
			h->copy = 16;
			h->len = (u32)regs->regs[12] * 8;
			g_keys++;
			p = pend_get((u32)tid, 1);
			if (p) {
				p->buf = regs->regs[0];
				p->len = h->len;
			}
		} else {
			struct kg_pend *p = pend_get((u32)tid, 0);

			h->kind = 2;
			h->copy = 0;
			h->len = 0;
			g_plains++;
			if (p) {
				u32 n = p->len;
				long r;

				if (n > MAX_COPY)
					n = MAX_COPY;
				if (n) {
					r = p_cfu_nf ? p_cfu_nf(h->data,
						(const void __user *)(unsigned long)p->buf,
						n) : -1;
					h->copy = (r < 0) ? 0 : (u32)(n - r);
				}
				h->len = p->len;
				p->valid = 0;
			}
		}
		step_add(current);
	}
	spin_unlock_irqrestore(&g_lock, flags);

	if (p_enable_ss) {
		p_enable_ss(current);
	} else {
		u64 md = read_sysreg(mdscr_el1);
		write_sysreg(md | DBG_MDSCR_MDE | DBG_MDSCR_SS, mdscr_el1);
		isb();
		regs->pstate |= DBG_SPSR_SS;
	}
	return 0;

orig:
	if (g_orig_bp)
		return g_orig_bp(unused, esr, regs);
	return 0;
}

static long kg_remote(pid_t pid, u64 addr, void *kbuf, u32 len, int write)
{
	struct pid *p;
	struct task_struct *t;
	struct mm_struct *mm;
	long r;

	if (!p_find_get_pid || !p_get_pid_task || !p_get_task_mm ||
	    !p_mmput || !p_put_pid || !p_arvm || !p_put_task_struct)
		return -EOPNOTSUPP;
	p = p_find_get_pid(pid);
	if (!p)
		return -ESRCH;
	t = p_get_pid_task(p, PIDTYPE_PID);
	p_put_pid(p);
	if (!t)
		return -ESRCH;
	mm = p_get_task_mm(t);
	p_put_task_struct(t);
	if (!mm)
		return -EINVAL;
	r = p_arvm(mm, (unsigned long)addr, kbuf, (int)len,
		   write ? (FOLL_FORCE | FOLL_WRITE) : FOLL_FORCE);
	p_mmput(mm);
	return r;
}

static struct miscdevice kg_misc;

struct hdr {
	char cmd;
	__u64 p1, p2, p3, sz;
} __attribute__((packed));

/* ---------- UDP capture (ported from enenH/enkernel udp_capture.c) ---------- */
#define KG_UDP_RING        256
#define KG_UDP_MAX_PAYLOAD 2048
#define KG_UDP_READ_MAX    32

struct kg_udp_pkt {
	u64 seq;
	u64 ts_ns;
	u32 src_ip;
	u32 dst_ip;
	u16 src_port;
	u16 dst_port;
	u16 len;
	u16 flags;
	u8  payload[KG_UDP_MAX_PAYLOAD];
};

static DEFINE_MUTEX(g_udp_init_lock);
static DEFINE_SPINLOCK(g_udp_lock);
static struct kprobe g_udp_kp;
static bool g_udp_hooked;
static bool g_udp_enabled;
static kuid_t g_udp_uid;
static u16 g_udp_minlen = 16;
static u16 g_udp_maxlen = KG_UDP_MAX_PAYLOAD;
static u64 g_udp_seq;
static u64 g_udp_captured;
static struct kg_udp_pkt *g_udp_ring_mem;
static struct kg_udp_pkt *g_udp_stage;
static u32 g_udp_head, g_udp_tail, g_udp_count;
static long (*p_skb_copy_bits)(const struct sk_buff *skb, int offset,
			       void *to, int len);

static bool kg_udp_sock_ok(const struct sock *sk)
{
	if (!sk)
		return false;
	if (READ_ONCE(sk->sk_type) != SOCK_DGRAM ||
	    READ_ONCE(sk->sk_protocol) != IPPROTO_UDP)
		return false;
	return uid_eq(sk->sk_uid, g_udp_uid);
}

static int kg_udp_fill(struct sk_buff *skb, struct kg_udp_pkt *out)
{
	const struct iphdr *ip;
	const struct udphdr *udp;
	int plen, copy, off;

	if (!skb || skb->protocol != htons(ETH_P_IP))
		return -EINVAL;
	ip = ip_hdr(skb);
	udp = udp_hdr(skb);
	if (!ip || !udp || ip->version != 4 || ip->protocol != IPPROTO_UDP)
		return -EINVAL;
	plen = ntohs(udp->len) - (int)sizeof(*udp);
	if (plen < (int)g_udp_minlen)
		return -EINVAL;
	out->src_ip = ip->saddr;
	out->dst_ip = ip->daddr;
	out->src_port = ntohs(udp->source);
	out->dst_port = ntohs(udp->dest);
	out->flags = 0;
	copy = plen;
	if (copy > (int)g_udp_maxlen)
		copy = g_udp_maxlen;
	if (copy > (int)KG_UDP_MAX_PAYLOAD) {
		copy = KG_UDP_MAX_PAYLOAD;
		out->flags |= 1;
	}
	off = skb_transport_offset(skb) + (int)sizeof(*udp);
	if (!p_skb_copy_bits || p_skb_copy_bits(skb, off, out->payload, copy))
		return -EFAULT;
	out->len = (u16)copy;
	return 0;
}

static int kg_udp_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs->regs[0];
	struct sk_buff *skb = (struct sk_buff *)regs->regs[1];
	struct kg_udp_pkt *slot;
	unsigned long flags;

	(void)p;
	if (!smp_load_acquire(&g_udp_enabled))
		return 0;
	if (!kg_udp_sock_ok(sk))
		return 0;

	spin_lock_irqsave(&g_udp_lock, flags);
	if (!g_udp_enabled || !kg_udp_sock_ok(sk) || !g_udp_ring_mem) {
		spin_unlock_irqrestore(&g_udp_lock, flags);
		return 0;
	}
	if (g_udp_count == KG_UDP_RING) {
		g_udp_tail = (g_udp_tail + 1) % KG_UDP_RING;
		g_udp_count--;
	}
	slot = &g_udp_ring_mem[g_udp_head];
	if (!kg_udp_fill(skb, slot)) {
		slot->seq = ++g_udp_seq;
		slot->ts_ns = ktime_get_mono_fast_ns();
		g_udp_head = (g_udp_head + 1) % KG_UDP_RING;
		g_udp_count++;
		g_udp_captured++;
	}
	spin_unlock_irqrestore(&g_udp_lock, flags);
	return 0;
}
NOKPROBE_SYMBOL(kg_udp_fill);
NOKPROBE_SYMBOL(kg_udp_pre);

static void kg_udp_stop_locked(void)
{
	unsigned long flags;

	if (g_udp_hooked) {
		unregister_kprobe(&g_udp_kp);
		g_udp_hooked = false;
	}
	spin_lock_irqsave(&g_udp_lock, flags);
	g_udp_enabled = false;
	g_udp_head = g_udp_tail = g_udp_count = 0;
	spin_unlock_irqrestore(&g_udp_lock, flags);
}

static int kg_udp_start(pid_t pid, u16 minlen, u16 maxlen)
{
	struct task_struct *task;
	struct pid *p;
	kuid_t uid;
	unsigned long flags;
	int ret = 0;

	if (pid <= 0)
		return -EINVAL;
	if (!p_find_get_pid || !p_get_pid_task || !p_put_task_struct || !p_put_pid)
		return -EOPNOTSUPP;
	if (!minlen)
		minlen = 16;
	if (!maxlen || maxlen > KG_UDP_MAX_PAYLOAD)
		maxlen = KG_UDP_MAX_PAYLOAD;
	if (minlen > maxlen)
		return -EINVAL;

	p = p_find_get_pid(pid);
	if (!p)
		return -ESRCH;
	task = p_get_pid_task(p, PIDTYPE_PID);
	p_put_pid(p);
	if (!task)
		return -ESRCH;
	uid = task_uid(task);
	p_put_task_struct(task);

	mutex_lock(&g_udp_init_lock);
	kg_udp_stop_locked();
	if (!g_udp_ring_mem) {
		unsigned long bytes = sizeof(struct kg_udp_pkt) * KG_UDP_RING;
		g_udp_ring_mem = vmalloc(bytes);
		g_udp_stage = vmalloc(sizeof(struct kg_udp_pkt) * KG_UDP_READ_MAX);
		if (!g_udp_ring_mem || !g_udp_stage) {
			vfree(g_udp_ring_mem); vfree(g_udp_stage);
			g_udp_ring_mem = NULL; g_udp_stage = NULL;
			mutex_unlock(&g_udp_init_lock);
			return -ENOMEM;
		}
		memset(g_udp_ring_mem, 0, bytes);
		memset(g_udp_stage, 0, sizeof(struct kg_udp_pkt) * KG_UDP_READ_MAX);
	}
	memset(&g_udp_kp, 0, sizeof(g_udp_kp));
	g_udp_kp.symbol_name = "udp_queue_rcv_one_skb";
	g_udp_kp.pre_handler = kg_udp_pre;
	ret = register_kprobe(&g_udp_kp);
	if (ret)
		goto out;
	g_udp_hooked = true;
	g_udp_uid = uid;
	g_udp_minlen = minlen;
	g_udp_maxlen = maxlen;
	spin_lock_irqsave(&g_udp_lock, flags);
	g_udp_seq = 0;
	g_udp_captured = 0;
	g_udp_head = g_udp_tail = g_udp_count = 0;
	spin_unlock_irqrestore(&g_udp_lock, flags);
	smp_store_release(&g_udp_enabled, true);
out:
	mutex_unlock(&g_udp_init_lock);
	return ret;
}

static ssize_t kg_read(struct file *f, char __user *buf, size_t sz, loff_t *off)
{
	struct hdr h;

	if (sz < sizeof(h))
		return -EINVAL;
	if (k_cfu(&h, buf, sizeof(h)))
		return -EFAULT;

	switch (h.cmd) {
	case 1: { /* ARM: p1=tgid p2=key_site p3=ret_site */
		if (!h.p2 || (h.p2 & 3) || (h.p3 & 3))
			return -EINVAL;
		if (!p_smp_call)
			return -EOPNOTSUPP;
		g_tgid = (pid_t)h.p1;
		g_key_site = h.p2;
		g_ret_site = h.p3;
		g_armed = 1;
		smp_wmb();
		p_smp_call(arm_cpu, NULL, 1);
		arm_cpu(NULL);
		h.p1 = dbg_rd(0, SLOT_KEY);
		h.p2 = dbg_rd(1, SLOT_KEY);
		h.p3 = dbg_rd(0, SLOT_RET);
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 2: { /* DISARM */
		g_armed = 0;
		smp_wmb();
		if (p_smp_call) {
			p_smp_call(disarm_cpu, NULL, 1);
			disarm_cpu(NULL);
		}
		return sizeof(h);
	}
	case 3: { /* PULL: p1=start_seq, sz=room */
		u64 first, cur, start = h.p1, next;
		int n = 0;
		size_t room = sz - sizeof(h);
		size_t rsz = sizeof(struct kg_hit);
		unsigned long flags;

		spin_lock_irqsave(&g_lock, flags);
		first = (g_seq > MAX_HITS) ? (g_seq - MAX_HITS) : 0;
		cur = (start < first) ? first : start;
		while (cur < g_seq && n < 16) {
			struct kg_hit *s = &g_hits[cur % MAX_HITS];

			if (s->seq == cur) {
				if ((size_t)(n + 1) * rsz > room)
					break;
				copy_hit(&g_stage[n], s);
				n++;
			}
			cur++;
		}
		next = cur;
		spin_unlock_irqrestore(&g_lock, flags);

		h.p1 = (u64)n;
		h.p2 = (u64)next;
		h.p3 = g_total;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		if (n && k_ctu(buf + sizeof(h), g_stage,
				      (size_t)n * rsz))
			return -EFAULT;
		return sizeof(h) + (size_t)n * rsz;
	}
	case 4: { /* RESET */
		unsigned long flags;
		int i;

		spin_lock_irqsave(&g_lock, flags);
		g_seq = g_total = g_keys = g_plains = 0;
		for (i = 0; i < MAX_PEND; i++)
			g_pend[i].valid = 0;
		spin_unlock_irqrestore(&g_lock, flags);
		h.p1 = h.p2 = h.p3 = h.sz = 0;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 5: { /* STAT */
		struct kg_stat st;
		unsigned long flags;

		if (sz < sizeof(h) + sizeof(st))
			return -EINVAL;
		spin_lock_irqsave(&g_lock, flags);
		st.total = g_total;
		st.keys = g_keys;
		st.plains = g_plains;
		st.seq = g_seq;
		spin_unlock_irqrestore(&g_lock, flags);
		st.key_site = g_key_site;
		st.ret_site = g_ret_site;
		st.armed = (u32)g_armed;
		st.tgid = (u32)g_tgid;
		st.pad = 0;
		if (k_ctu(buf + sizeof(h), &st, sizeof(st)))
			return -EFAULT;
		return sizeof(h) + sizeof(st);
	}
	case 13: { /* THREAD ENV: p1=tgid p2=tid -> {tls, apga_lo, apga_hi, algo, status} */
		struct kg_env { __u64 tls, lo, hi; __u32 algo; __s32 status; } e;
		struct pid *pp = NULL;
		struct task_struct *tt = NULL;

		e.tls = 0; e.lo = 0; e.hi = 0; e.algo = 0; e.status = 0;
		if (!p_find_get_pid || !p_get_pid_task || !p_put_pid || !p_put_task_struct)
			return -EOPNOTSUPP;
		pp = p_find_get_pid((pid_t)h.p2);
		if (!pp)
			return -ESRCH;
		tt = p_get_pid_task(pp, PIDTYPE_PID);
		p_put_pid(pp);
		if (!tt)
			return -ESRCH;
		if (tt->tgid != (pid_t)h.p1) {
			p_put_task_struct(tt);
			return -ESRCH;
		}
		e.tls = (__u64)tt->thread.uw.tp_value;
#if defined(CONFIG_ARM64_PTR_AUTH)
		e.lo = (__u64)tt->thread.keys_user.apga.lo;
		e.hi = (__u64)tt->thread.keys_user.apga.hi;
#endif
		p_put_task_struct(tt);
		if (sz < sizeof(h) + sizeof(e))
			return -EINVAL;
		if (k_ctu(buf + sizeof(h), &e, sizeof(e)))
			return -EFAULT;
		h.sz = sizeof(e);
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h) + sizeof(e);
	}
	case 6: { /* READ MEM: p1=pid p2=addr p3=len */
		u32 len = (u32)h.p3;
		long r;

		if (!len || len > sizeof(g_kbuf) || sz < sizeof(h) + len)
			return -EINVAL;
		r = kg_remote((pid_t)h.p1, h.p2, g_kbuf, len, 0);
		if (r < 0)
			return r;
		if (!r)
			return -EFAULT;
		if (k_ctu(buf + sizeof(h), g_kbuf, r))
			return -EFAULT;
		h.sz = (u64)r;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h) + r;
	}
	case 7: { /* WRITE MEM: p1=pid p2=addr p3=len, data after hdr */
		u32 len = (u32)h.p3;
		long r;

		if (!len || len > sizeof(g_kbuf) || sz < sizeof(h) + len)
			return -EINVAL;
		if (k_cfu(g_kbuf, buf + sizeof(h), len))
			return -EFAULT;
		r = kg_remote((pid_t)h.p1, h.p2, g_kbuf, len, 1);
		h.sz = (r < 0) ? 0 : (u64)r;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return (r < 0) ? r : sizeof(h);
	}
	case 8: { /* UNLINK device node */
		if (!g_unlinked) {
			misc_deregister(&kg_misc);
			g_unlinked = 1;
		}
		h.p1 = 0;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 9: { /* UNHIDE module */
		int rr = 0;

		if (g_hidden && p_kobject_add && g_parent) {
			if (p_module_mutex && p_mutex_lock)
				p_mutex_lock(p_module_mutex);
			rr = p_kobject_add(&THIS_MODULE->mkobj.kobj, g_parent,
					   "%s", THIS_MODULE->name);
			raw_list_add(&THIS_MODULE->list, g_prev);
			if (p_module_mutex && p_mutex_unlock)
				p_mutex_unlock(p_module_mutex);
			g_hidden = 0;
		}
		h.p1 = (u64)(long)rr;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 10: { /* DIAG: BVR5/BCR5/BVR4/BCR4 */
		u64 v[4];

		if (sz < sizeof(h) + sizeof(v))
			return -EINVAL;
		v[0] = dbg_rd(0, SLOT_KEY);
		v[1] = dbg_rd(1, SLOT_KEY);
		v[2] = dbg_rd(0, SLOT_RET);
		v[3] = dbg_rd(1, SLOT_RET);
		if (k_ctu(buf + sizeof(h), v, sizeof(v)))
			return -EFAULT;
		return sizeof(h) + sizeof(v);
	}
	case 11: { /* TEST: 写 BVR5/BCR5 立刻回读 */
		u64 v[6];

		if (sz < sizeof(h) + sizeof(v))
			return -EINVAL;
		v[0] = dbg_rd(0, SLOT_KEY);
		v[1] = dbg_rd(1, SLOT_KEY);
		dbg_wr(0, SLOT_KEY, 0x1111222233334444ULL);
		dbg_wr(1, SLOT_KEY, 0x1E5UL);
		v[2] = dbg_rd(0, SLOT_KEY);
		v[3] = dbg_rd(1, SLOT_KEY);
		v[4] = read_sysreg(mdscr_el1);
		v[5] = read_sysreg(oslsr_el1);
		if (k_ctu(buf + sizeof(h), v, sizeof(v)))
			return -EFAULT;
		return sizeof(h) + sizeof(v);
	}
	case 12: { /* DIAGALL: 6x BVR + 6x BCR */
		u64 v[12];
		int i;

		if (sz < sizeof(h) + sizeof(v))
			return -EINVAL;
		for (i = 0; i < 6; i++) {
			v[i] = dbg_rd(0, i);
			v[6 + i] = dbg_rd(1, i);
		}
		if (k_ctu(buf + sizeof(h), v, sizeof(v)))
			return -EFAULT;
		return sizeof(h) + sizeof(v);
	}
	case 14: { /* UDP START: p1=pid p2=minlen p3=maxlen */
		int rr;

		rr = kg_udp_start((pid_t)h.p1, (u16)h.p2, (u16)h.p3);
		h.p1 = (u64)(long)rr;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 15: { /* UDP PULL: drains ring, sz=room */
		int n = 0;
		size_t ent = sizeof(struct kg_udp_pkt);
		size_t room = sz - sizeof(h);
		unsigned long flags;

		if (!g_udp_stage || sz < sizeof(h))
			return -EINVAL;
		spin_lock_irqsave(&g_udp_lock, flags);
		while (g_udp_ring_mem && g_udp_count > 0 && n < KG_UDP_READ_MAX &&
		       (size_t)(n + 1) * ent <= room) {
			memcpy(&g_udp_stage[n], &g_udp_ring_mem[g_udp_tail], ent);
			g_udp_tail = (g_udp_tail + 1) % KG_UDP_RING;
			g_udp_count--;
			n++;
		}
		spin_unlock_irqrestore(&g_udp_lock, flags);
		if (n && k_ctu(buf + sizeof(h), g_udp_stage, (size_t)n * ent))
			return -EFAULT;
		h.p1 = (u64)n;
		h.p2 = g_udp_captured;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h) + (size_t)n * ent;
	}
	case 16: { /* UDP STOP */
		mutex_lock(&g_udp_init_lock);
		kg_udp_stop_locked();
		mutex_unlock(&g_udp_init_lock);
		h.p1 = 0;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 20: { /* DIAG find_get_pid + put_pid */
		struct pid *pp;
		if (!p_find_get_pid || !p_put_pid)
			return -EOPNOTSUPP;
		pp = p_find_get_pid((pid_t)h.p1);
		if (!pp)
			return -ESRCH;
		p_put_pid(pp);
		h.p1 = 0;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 21: { /* DIAG + get_pid_task + put_task_struct */
		struct pid *pp;
		struct task_struct *tt;
		if (!p_find_get_pid || !p_get_pid_task || !p_put_pid || !p_put_task_struct)
			return -EOPNOTSUPP;
		pp = p_find_get_pid((pid_t)h.p1);
		if (!pp)
			return -ESRCH;
		tt = p_get_pid_task(pp, PIDTYPE_PID);
		p_put_pid(pp);
		if (!tt)
			return -ESRCH;
		p_put_task_struct(tt);
		h.p1 = 0;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 22: { /* DIAG + get_task_mm + mmput */
		struct pid *pp;
		struct task_struct *tt;
		struct mm_struct *mm;
		if (!p_find_get_pid || !p_get_pid_task || !p_put_pid ||
		    !p_put_task_struct || !p_get_task_mm || !p_mmput)
			return -EOPNOTSUPP;
		pp = p_find_get_pid((pid_t)h.p1);
		if (!pp)
			return -ESRCH;
		tt = p_get_pid_task(pp, PIDTYPE_PID);
		p_put_pid(pp);
		if (!tt)
			return -ESRCH;
		mm = p_get_task_mm(tt);
		p_put_task_struct(tt);
		if (!mm)
			return -EINVAL;
		p_mmput(mm);
		h.p1 = 0;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h);
	}
	case 23: { /* DIAG + access_remote_vm(p1=pid p2=addr p3=len) */
		struct pid *pp;
		struct task_struct *tt;
		struct mm_struct *mm;
		u32 len = (u32)h.p3;
		long r;
		if (!len || len > sizeof(g_kbuf) || sz < sizeof(h) + len)
			return -EINVAL;
		if (!p_find_get_pid || !p_get_pid_task || !p_put_pid ||
		    !p_put_task_struct || !p_get_task_mm || !p_mmput || !p_arvm)
			return -EOPNOTSUPP;
		pp = p_find_get_pid((pid_t)h.p1);
		if (!pp)
			return -ESRCH;
		tt = p_get_pid_task(pp, PIDTYPE_PID);
		p_put_pid(pp);
		if (!tt)
			return -ESRCH;
		mm = p_get_task_mm(tt);
		p_put_task_struct(tt);
		if (!mm)
			return -EINVAL;
		r = p_arvm(mm, (unsigned long)h.p2, g_kbuf, (int)len, FOLL_FORCE);
		p_mmput(mm);
		if (r < 0)
			return r;
		if (!r)
			return -EFAULT;
		if (k_ctu(buf + sizeof(h), g_kbuf, r))
			return -EFAULT;
		h.sz = (u64)r;
		if (k_ctu(buf, &h, sizeof(h)))
			return -EFAULT;
		return sizeof(h) + r;
	}
	default:
		return -EINVAL;
	}
}

static const struct file_operations kg_fops = {
	.owner = THIS_MODULE,
	.read = kg_read,
};

static struct miscdevice kg_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = DEVNAME,
	.fops = &kg_fops,
	.mode = 0666,
};

static void unhide_self(void)
{
	if (!g_hidden)
		return;
	if (p_kobject_add && g_parent) {
		if (p_module_mutex && p_mutex_lock)
			p_mutex_lock(p_module_mutex);
		p_kobject_add(&THIS_MODULE->mkobj.kobj, g_parent,
			      "%s", THIS_MODULE->name);
		raw_list_add(&THIS_MODULE->list, g_prev);
		if (p_module_mutex && p_mutex_unlock)
			p_mutex_unlock(p_module_mutex);
		g_hidden = 0;
	}
}

static void hide_self(void)
{
	/* 拿不到 module_mutex 就不藏，宁可可见也不要冒 list 竞态的险 */
	if (!p_module_mutex || !p_mutex_lock || !p_mutex_unlock || !p_kobject_del)
		return;
	p_mutex_lock(p_module_mutex);
	raw_list_del(&THIS_MODULE->list);
	p_kobject_del(&THIS_MODULE->mkobj.kobj);
	p_mutex_unlock(p_module_mutex);
	g_hidden = 1;
}

static int resolve_syms(void)
{
	static struct kprobe kp;
	int ret;

	kp.symbol_name = "kallsyms_lookup_name";

	ret = register_kprobe(&kp);
	if (ret)
		return ret;
	p_lookup = (void *)kp.addr;
	unregister_kprobe(&kp);
	if (!p_lookup)
		return -ENOENT;

	g_dfi = (struct fault_info *)p_lookup("debug_fault_info");
	if (!g_dfi)
		return -ENOENT;
	g_orig_bp = g_dfi[0].fn;

	p_arvm = (void *)p_lookup("access_remote_vm");
	p_smp_call = (void *)p_lookup("smp_call_function");
	p_find_get_pid = (void *)p_lookup("find_get_pid");
	p_get_pid_task = (void *)p_lookup("get_pid_task");
	p_get_task_mm = (void *)p_lookup("get_task_mm");
	p_put_task_struct = (void *)p_lookup("put_task_struct");
	p_mmput = (void *)p_lookup("mmput");
	p_put_pid = (void *)p_lookup("put_pid");
	p_kobject_del = (void *)p_lookup("kobject_del");
	p_kobject_add = (void *)p_lookup("kobject_add");
	p_cfu_nf = (void *)p_lookup("copy_from_user_nofault");
	p_skb_copy_bits = (void *)p_lookup("skb_copy_bits");

	p_enable_ss = (void *)p_lookup("user_enable_single_step");
	p_disable_ss = (void *)p_lookup("user_disable_single_step");
	p_reg_step_hook = (void *)p_lookup("register_user_step_hook");
	p_unreg_step_hook = (void *)p_lookup("unregister_user_step_hook");
	if (!p_enable_ss || !p_disable_ss)
		return -ENOENT;
#ifndef KG_NO_STEP_HOOK
	if (!p_reg_step_hook || !p_unreg_step_hook)
		return -ENOENT;
#endif

	p_module_mutex = (struct mutex *)p_lookup("module_mutex");
	p_mutex_lock = (void *)p_lookup("mutex_lock");
	p_mutex_unlock = (void *)p_lookup("mutex_unlock");

	return 0;
}

static int __init kg_init(void)
{
	int ret;

	ret = resolve_syms();
	if (ret)
		return ret;

#ifndef KG_NO_STEP_HOOK
	g_step_hook.fn = kg_step_fn;
	p_reg_step_hook(&g_step_hook);
#endif
	g_dfi[0].fn = kg_bp_handler;
	smp_wmb();
	ret = misc_register(&kg_misc);
	if (ret) {
		g_dfi[0].fn = g_orig_bp;
		p_unreg_step_hook(&g_step_hook);
		return ret;
	}
	g_prev = THIS_MODULE->list.prev;
	g_parent = THIS_MODULE->mkobj.kobj.parent;
	hide_self();
	return 0;
}

static void __exit kg_exit(void)
{
	mutex_lock(&g_udp_init_lock);
	kg_udp_stop_locked();
	mutex_unlock(&g_udp_init_lock);
	if (g_udp_ring_mem) { vfree(g_udp_ring_mem); g_udp_ring_mem = NULL; }
	if (g_udp_stage) { vfree(g_udp_stage); g_udp_stage = NULL; }
	g_armed = 0;
	smp_wmb();
	if (p_smp_call) {
		p_smp_call(disarm_cpu, NULL, 1);
		disarm_cpu(NULL);
	}
	if (g_dfi)
		g_dfi[0].fn = g_orig_bp;
	if (p_unreg_step_hook)
		p_unreg_step_hook(&g_step_hook);
	unhide_self();
	if (!g_unlinked)
		misc_deregister(&kg_misc);
}

module_init(kg_init);
module_exit(kg_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("kgate hwreg v16");
