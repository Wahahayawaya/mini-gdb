/*
 * ptrace_dbg.c -- 一个用 ptrace + DWARF 调试信息复刻 GDB 核心机制的最小调试器。
 *
 * 它能做两件 GDB 最基本的事:
 *   1) 在 "源文件:行号" 处下断点   (用 DWARF 行号表把源码行翻译成机器地址,
 *      再用 ptrace 往该地址写 INT3 指令 0xCC)
 *   2) 断点命中后打印该处所有局部变量的值
 *      (遍历 DWARF DIE 找出 PC 所在作用域里的 DW_TAG_variable,
 *       解析其 DW_AT_location 位置表达式, 结合寄存器/栈/CFA 算出变量地址,
 *       再用 ptrace 从被调试进程内存里把值读出来)
 *
 * 用法: ./ptrace_dbg <target> <srcfile> <lineno>
 * 例:   ./ptrace_dbg ./target target.c 11
 *
 * 依赖: libelf + libdw (elfutils), 仅支持 x86-64 Linux。
 * 编译: 见 Makefile
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <elf.h>
#include <sys/personality.h>
#include <dwarf.h>
#include <elfutils/libdw.h>
#include <gelf.h>

/* ------------------------------------------------------------------ */
/* 小工具                                                              */
/* ------------------------------------------------------------------ */
static void die(const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    if (errno) fprintf(stderr, ": %s", strerror(errno));
    fputc('\n', stderr);
    exit(1);
}

/* 取路径的文件名部分 (用于和 DWARF 里的源文件名做 basename 比较) */
static const char *basename_of(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

/* ------------------------------------------------------------------ */
/* 第一部分: ptrace 基础原语                                           */
/* ------------------------------------------------------------------ */

/* 从被调试进程的地址 addr 处读一个 word (8 字节)。
 * PTRACE_PEEKTEXT / PEEKDATA 在 Linux 上等价 (文本段与数据段不区分)。*/
static long peek_word(pid_t pid, unsigned long addr)
{
    errno = 0;
    long v = ptrace(PTRACE_PEEKTEXT, pid, (void *)addr, NULL);
    if (v == -1 && errno) die("peek_word @ %#lx", addr);
    return v;
}

/* 往被调试进程的地址 addr 处写一个 word */
static void poke_word(pid_t pid, unsigned long addr, long data)
{
    if (ptrace(PTRACE_POKETEXT, pid, (void *)addr, (void *)data) == -1)
        die("poke_word @ %#lx", addr);
}

/* 从被调试进程读 len 字节到本地 buf */
static void read_mem(pid_t pid, unsigned long addr, void *buf, size_t len)
{
    size_t i = 0;
    while (i < len) {
        long w = peek_word(pid, addr + i);
        size_t chunk = len - i;
        if (chunk > sizeof(long)) chunk = sizeof(long);
        memcpy((char *)buf + i, &w, chunk);
        i += chunk;
    }
}

/* 读全部通用寄存器 */
static void get_regs(pid_t pid, struct user_regs_struct *r)
{
    if (ptrace(PTRACE_GETREGS, pid, NULL, r) == -1) die("GETREGS");
}
static void set_regs(pid_t pid, struct user_regs_struct *r)
{
    if (ptrace(PTRACE_SETREGS, pid, NULL, r) == -1) die("SETREGS");
}

/* ------------------------------------------------------------------ */
/* 第二部分: 设置/恢复 INT3 软件断点                                   */
/*                                                                      */
/* GDB 的软件断点原理: 把目标地址处那条指令的第一个字节替换成 0xCC    */
/* (x86 INT3)。进程执行到那里会陷入内核并产生 SIGTRAP, 调试器即可接管。*/
/* 恢复时要把原字节写回, 并把 RIP 回退 1 (因为 INT3 执行后 RIP 指向    */
/* 断点地址 + 1)。                                                      */
/* ------------------------------------------------------------------ */
struct breakpoint {
    unsigned long addr;   /* 运行时地址 (含加载偏移) */
    long          orig;   /* 被替换前的原 word (低字节为原指令首字节) */
};

static void set_bp(pid_t pid, struct breakpoint *bp)
{
    long orig = peek_word(pid, bp->addr);
    bp->orig = orig;
    /* 只改最低字节为 0xCC, 其余字节保持原样 */
    poke_word(pid, bp->addr, (orig & ~0xffL) | 0xCC);
}

static void clear_bp(pid_t pid, struct breakpoint *bp)
{
    poke_word(pid, bp->addr, bp->orig);
}

/* ------------------------------------------------------------------ */
/* 第三部分: 加载偏移 (load bias)                                       */
static unsigned long load_bias_of_elf(pid_t pid, const char *target_abspath)
{
    int fd = open(target_abspath, O_RDONLY);
    if (fd < 0) die("open %s", target_abspath);
    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) die("elf_begin");

    size_t phnum;
    elf_getphdrnum(elf, &phnum);
    unsigned long link_base = 0;
    for (size_t i = 0; i < phnum; i++) {
        GElf_Phdr ph; gelf_getphdr(elf, i, &ph);
        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X)) {
            link_base = ph.p_vaddr;        /* 第一个可执行段的链接地址 */
            break;
        }
    }
    elf_end(elf); close(fd);

    /* 再从 /proc/maps 取运行时映射起点 */
    char path[64]; snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) die("open %s", path);
    unsigned long start, end; char line[512], perms[8];
    unsigned long map_start = 0;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (strchr(perms, 'x') && strstr(line, basename_of(target_abspath))) {
            map_start = start; break;
        }
    }
    fclose(f);
    if (!map_start) die("找不到可执行映射");
    return map_start - link_base;   /* bias */
}

/* ------------------------------------------------------------------ */
/* 第四部分: 用 DWARF 行号表把 "源文件:行号" 翻译成机器地址             */
/*                                                                      */
/* .debug_line 段记录了 "源码行 <-> 机器地址" 的映射表。libdw 的        */
/* dwarf_getsrc_file 直接按文件名+行号查表, 返回所有匹配的 Dwarf_Line。*/
/* ------------------------------------------------------------------ */
static unsigned long addr_for_srcline(Dwarf *dbg, const char *srcfile, int lineno)
{
    Dwarf_Line **srcs; size_t nsrcs;
    /* col=0 表示不限定列。返回所有该行对应的地址 (一行源码可能对应多个地址) */
    if (dwarf_getsrc_file(dbg, srcfile, lineno, 0, &srcs, &nsrcs) != 0 || nsrcs == 0)
        die("在 DWARF 行号表里找不到 %s:%d", srcfile, lineno);

    /* 优先选择 "语句起始 (begin_statement)" 且不是 end-of-sequence 的项 */
    Dwarf_Line *pick = srcs[0];
    for (size_t i = 0; i < nsrcs; i++) {
        Dwarf_Line *l = srcs[i];
        bool end_seq; dwarf_lineendsequence(l, &end_seq);
        bool begin;   dwarf_linebeginstatement(l, &begin);
        if (!end_seq && begin) { pick = l; break; }
    }
    Dwarf_Addr addr;
    if (dwarf_lineaddr(pick, &addr) != 0) die("dwarf_lineaddr");
    free(srcs);
    return addr;
}

/* ------------------------------------------------------------------ */
/* 第五部分: 定位断点 PC 所在的作用域, 收集局部变量 DIE                 */
/*                                                                      */
/* DWARF 用一棵 DIE 树描述程序结构:                                     */
/*   DW_TAG_compile_unit                                                */
/*     DW_TAG_subprogram (函数, 有 low_pc/high_pc 标出地址范围)         */
/*       DW_TAG_variable   (局部变量, 有 DW_AT_location)                */
/*       DW_TAG_lexical_block (词法块 { ... }, 也有地址范围)            */
/*         DW_TAG_variable ...                                          */
/* 给定一个 PC, 只要沿着 low_pc<=PC<high_pc 的子树往下走, 收集遇到的    */
/* DW_TAG_variable, 就是该 PC 处所有"在作用域内"的局部变量。            */
/* ------------------------------------------------------------------ */
struct var_info {
    Dwarf_Die die;          /* 变量 DIE */
    char      name[128];
};

struct var_list {
    struct var_info items[64];
    size_t n;
};

static void var_list_add(struct var_list *vl, Dwarf_Die *die)
{
    if (vl->n >= 64) return;
    const char *nm = dwarf_diename(die);
    if (!nm) return;
    /* 必须有 DW_AT_location (否则是已优化掉/无位置的变量) */
    if (!dwarf_hasattr(die, DW_AT_location)) return;
    vl->items[vl->n].die = *die;
    strncpy(vl->items[vl->n].name, nm, sizeof(vl->items[vl->n].name) - 1);
    vl->n++;
}

/* 判断 PC 是否落在 DIE 的地址范围 [low_pc, high_pc) 内 */
static bool pc_in_die_range(Dwarf_Die *die, Dwarf_Addr pc)
{
    Dwarf_Addr lo, hi;
    if (dwarf_lowpc(die, &lo) != 0) return false;
    if (dwarf_highpc(die, &hi) != 0) return false;
    /* libdw 的 dwarf_highpc 已自动把 "相对偏移" 形式换算成绝对地址 */
    return pc >= lo && pc < hi;
}

/* 递归扫描 DIE 子树, 收集 PC 所在作用域里的变量 */
static void scan_scope(Dwarf_Die *parent, Dwarf_Addr pc, struct var_list *vl)
{
    Dwarf_Die child;
    int rc = dwarf_child(parent, &child);
    if (rc > 0) return;     /* 无子节点 */
    if (rc < 0) return;
    do {
        int tag = dwarf_tag(&child);
        if (tag == DW_TAG_subprogram || tag == DW_TAG_lexical_block ||
            tag == DW_TAG_inlined_subroutine) {
            /* 这些是有地址范围的作用域容器: 只有 PC 落在范围内才进入 */
            if (pc_in_die_range(&child, pc))
                scan_scope(&child, pc, vl);
        } else if (tag == DW_TAG_variable || tag == DW_TAG_formal_parameter) {
            /* 局部变量或函数形参: 先记录, 后面再求值位置。
             * 严格来说应用位置列表的地址区间判断变量是否"存活",
             * 这里简化: 只要外层作用域匹配就纳入, 求值时若 PC 不在
             * 位置列表区间内会得到 LOC_UNKNOWN。*/
            var_list_add(vl, &child);
        }
    } while (dwarf_siblingof(&child, &child) == 0);
}

/* 在所有 CU 里找包含 PC 的函数, 收集其作用域内的局部变量 */
static void collect_vars_at(Dwarf *dbg, Dwarf_Addr pc, struct var_list *vl)
{
    Dwarf_CU *cu = NULL;
    Dwarf_CU *next;
    while (dwarf_get_units(dbg, cu, &next, NULL, NULL, NULL, NULL) == 0) {
        cu = next;
        Dwarf_Die cudie;
        if (dwarf_cu_info(cu, NULL, NULL, &cudie, NULL, NULL, NULL, NULL) != 0) continue;
        /* scan_scope 会先匹配 subprogram 的地址范围, 所以跨 CU 调用是安全的 */
        scan_scope(&cudie, pc, vl);
    }
}

/* ------------------------------------------------------------------ */
/* 第六部分: 求值 DWARF 位置表达式, 算出变量到底在哪里                  */
/*                                                                      */
/* DW_AT_location 的值是一个 "位置表达式" (location expression), 它是   */
/* 一个栈式的小字节码。常见操作 (x86-64 -O0):                          */
/*   DW_OP_fbreg <off>      : 变量在 "帧基址 + off" 处的内存里          */
/*   DW_OP_reg0..reg31      : 变量直接在寄存器 N 里                     */
/*   DW_OP_breg0..breg31 <off> : 寄存器 N 的值 + off (常用于帧基址)    */
/*   DW_OP_call_frame_cfa   : 取 CFA (调用帧地址, 通常=函数入口时栈顶)  */
/*   DW_OP_deref            : 栈顶当地址, 取该地址处的值压栈            */
/*   DW_OP_plus_uconst <n>  : 栈顶 += n                                 */
/*                                                                      */
/* "帧基址" 来自所在函数 DIE 的 DW_AT_frame_base, 本身又是一个位置       */
/* 表达式 (常见是 DW_OP_call_frame_cfa)。CFA 来自 .debug_frame CFI,     */
/* 它给出 "在 PC 处, CFA = 某寄存器 + 偏移" (典型: rbp + 16)。          */
/*                                                                      */
/* 所以求一个变量的值要分层:                                            */
/*   变量 DW_OP_fbreg off  ->  addr = frame_base + off                 */
/*   frame_base DW_OP_call_frame_cfa -> frame_base = CFA               */
/*   CFA (CFI) DW_OP_breg6 16 -> CFA = rbp + 16                        */
/*   rbp 用 ptrace GETREGS 拿到                                         */
/* 最后用 ptrace PEEK 从 addr 读出变量值。                              */
/* ------------------------------------------------------------------ */

/* 位置求值上下文 */
struct eval_ctx {
    pid_t pid;
    struct user_regs_struct *regs;
    Dwarf *dbg;
    Elf   *elf;
    Dwarf_CFI *cfi;        /* 选用的 CFI (.debug_frame 或 .eh_frame) */
    bool   cfi_is_eh;      /* true=eh_frame (地址是运行时), false=debug_frame (链接时) */
    Dwarf_Addr pc;         /* 链接时 PC (已扣除 bias) */
    Dwarf_Addr rt_pc;      /* 运行时 PC (含 bias) */
    uint64_t  frame_base;  /* 预先算好的帧基址 */
    bool      frame_base_ok;
};

/* DWARF x86-64 寄存器号 -> user_regs_struct 字段值 */
static uint64_t dwarf_reg_value(int regno, struct user_regs_struct *r)
{
    switch (regno) {
        case 0:  return r->rax;  case 1:  return r->rdx;
        case 2:  return r->rcx;  case 3:  return r->rbx;
        case 4:  return r->rsi;  case 5:  return r->rdi;
        case 6:  return r->rbp;  case 7:  return r->rsp;
        case 8:  return r->r8;   case 9:  return r->r9;
        case 10: return r->r10;  case 11: return r->r11;
        case 12: return r->r12;  case 13: return r->r13;
        case 14: return r->r14;  case 15: return r->r15;
        case 16: return r->rip;  /* 返回地址寄存器 */
        default: return 0;
    }
}

/* 用 CFI (.debug_frame 或 .eh_frame) 计算给定 PC 处的 CFA。
 * dwarf_frame_cfa 返回一个表达式 (典型 DW_OP_breg6, 16), 求值即得 CFA。
 * 关键: libdw 是从 ELF *文件*里读 CFI 的, FDE 里的地址都是链接时地址
 *       (.eh_frame 用 pcrel 编码, 相对 section 的 sh_addr 解码, 也是链接时),
 *       所以这里一律传链接时 PC。*/
static uint64_t compute_cfa(struct eval_ctx *ctx)
{
    if (!ctx->cfi) return 0;
    Dwarf_Frame *frame = NULL;
    if (dwarf_cfi_addrframe(ctx->cfi, ctx->pc, &frame) != 0) return 0;
    Dwarf_Op *ops; size_t n;
    if (dwarf_frame_cfa(frame, &ops, &n) != 0 || n == 0) return 0;
    /* CFA 表达式通常是单个 breg 操作, 直接求值 (不会再触发 call_frame_cfa 递归) */
    uint64_t stack[4]; int sp = 0;
    for (size_t i = 0; i < n; i++) {
        Dwarf_Op *op = &ops[i];
        switch (op->atom) {
            case DW_OP_breg0 ... DW_OP_breg31:
                stack[sp++] = dwarf_reg_value(op->atom - DW_OP_breg0, ctx->regs)
                              + (int64_t)op->number;
                break;
            case DW_OP_bregx:
                stack[sp++] = dwarf_reg_value((int)op->number, ctx->regs)
                              + (int64_t)op->number2;
                break;
            default:
                break;
        }
    }
    return sp ? stack[sp - 1] : 0;
}

/* 预先算好所在函数的帧基址 (DW_AT_frame_base) */
static uint64_t compute_frame_base(struct eval_ctx *ctx, Dwarf_Die *func_die)
{
    Dwarf_Attribute attr_mem;
    Dwarf_Attribute *a = dwarf_attr(func_die, DW_AT_frame_base, &attr_mem);
    if (!a) return 0;
    Dwarf_Op *ops; size_t n;
    if (dwarf_getlocation(a, &ops, &n) != 0) return 0;

    uint64_t stack[8]; int sp = 0;
    for (size_t i = 0; i < n; i++) {
        Dwarf_Op *op = &ops[i];
        switch (op->atom) {
            case DW_OP_call_frame_cfa:
                stack[sp++] = compute_cfa(ctx);
                break;
            case DW_OP_breg0 ... DW_OP_breg31:
                stack[sp++] = dwarf_reg_value(op->atom - DW_OP_breg0, ctx->regs)
                              + (int64_t)op->number;
                break;
            case DW_OP_fbreg:
                /* 帧基址表达式中一般不出现 fbreg, 出现就用已算的 frame_base */
                stack[sp++] = ctx->frame_base + (int64_t)op->number;
                break;
            case DW_OP_constu:
                stack[sp++] = (uint64_t)op->number;
                break;
            default:
                break;
        }
    }
    return sp ? stack[sp - 1] : 0;
}

/* 变量位置结果 */
struct location {
    enum { LOC_REG, LOC_ADDR, LOC_VALUE, LOC_UNKNOWN } kind;
    int      reg;        /* LOC_REG */
    uint64_t addr;       /* LOC_ADDR */
    uint64_t value;      /* LOC_VALUE (已确定数值, 无需再读内存) */
};

/* 求值变量的 DW_AT_location, 得出变量在哪。
 * 支持 location list: 用 dwarf_getlocation_addr 按 PC 取对应区间表达式。*/
static struct location eval_var_location(struct eval_ctx *ctx, Dwarf_Die *var_die)
{
    Dwarf_Attribute attr_mem;
    Dwarf_Attribute *a = dwarf_attr(var_die, DW_AT_location, &attr_mem);
    if (!a) return (struct location){.kind = LOC_UNKNOWN};

    Dwarf_Op *ops; size_t n;
    /* 先试单表达式; 若是 location list 则按 PC 取 */
    if (dwarf_getlocation(a, &ops, &n) != 0) {
        Dwarf_Op *ex[1]; size_t exl[1];
        int rc = dwarf_getlocation_addr(a, ctx->pc, ex, exl, 1);
        if (rc <= 0) return (struct location){.kind = LOC_UNKNOWN};
        ops = ex[0]; n = exl[0];
    }

    struct location loc = {.kind = LOC_UNKNOWN};
    uint64_t stack[8]; int sp = 0;
    int reg_loc = -1;
    bool is_stack_value = false;

    for (size_t i = 0; i < n; i++) {
        Dwarf_Op *op = &ops[i];
        switch (op->atom) {
            case DW_OP_reg0 ... DW_OP_reg31:
                reg_loc = op->atom - DW_OP_reg0;
                break;
            case DW_OP_breg0 ... DW_OP_breg31:
                stack[sp++] = dwarf_reg_value(op->atom - DW_OP_breg0, ctx->regs)
                              + (int64_t)op->number;
                break;
            case DW_OP_fbreg:
                /* 变量在 帧基址 + 偏移 处 -> 这是一个地址 */
                stack[sp++] = ctx->frame_base + (int64_t)op->number;
                break;
            case DW_OP_call_frame_cfa:
                stack[sp++] = compute_cfa(ctx);
                break;
            case DW_OP_constu:
                stack[sp++] = (uint64_t)op->number;
                break;
            case DW_OP_lit0 ... DW_OP_lit31:
                stack[sp++] = (uint64_t)(op->atom - DW_OP_lit0);
                break;
            case DW_OP_const1s: case DW_OP_const2s:
            case DW_OP_const4s: case DW_OP_const8s:
                stack[sp++] = (uint64_t)(int64_t)op->number;
                break;
            case DW_OP_plus_uconst:
                stack[sp-1] += (uint64_t)op->number;
                break;
            case DW_OP_plus:
                stack[sp-2] += stack[sp-1]; sp--;
                break;
            case DW_OP_minus:
                stack[sp-2] -= stack[sp-1]; sp--;
                break;
            case DW_OP_shl:
                stack[sp-2] = stack[sp-2] << stack[sp-1]; sp--;
                break;
            case DW_OP_deref: {
                uint64_t addr = stack[--sp];
                long w = peek_word(ctx->pid, addr);
                stack[sp++] = (uint64_t)w;
                break;
            }
            case DW_OP_deref_size: {
                uint64_t addr = stack[--sp];
                unsigned char buf[8] = {0};
                read_mem(ctx->pid, addr, buf, (size_t)op->number);
                uint64_t v = 0; memcpy(&v, buf, op->number);
                stack[sp++] = v;
                break;
            }
            case DW_OP_stack_value:
                /* 表达式明确表示 "栈顶就是值, 不是地址" */
                is_stack_value = true;
                break;
            default:
                /* 未实现的操作码; 这里只是教学工具, 跳过 */
                break;
        }
    }

    if (reg_loc >= 0) {
        loc.kind = LOC_REG; loc.reg = reg_loc;
    } else if (sp > 0) {
        if (is_stack_value) { loc.kind = LOC_VALUE; loc.value = stack[sp-1]; }
        else                { loc.kind = LOC_ADDR; loc.addr = stack[sp-1]; }
    }
    return loc;
}

/* ------------------------------------------------------------------ */
/* 第七部分: 读取并按类型打印变量值                                     */
/*                                                                      */
/* DW_AT_type 指向变量的类型 DIE。剥掉 typedef/const 等修饰后:           */
/*   DW_TAG_base_type        -> 按 encoding (有符号/无符号/浮点) 打印   */
/*   DW_TAG_pointer_type     -> 打印为指针 (十六进制地址)               */
/*   其它 (结构体/数组等)    -> 打印原始字节                            */
/* ------------------------------------------------------------------ */

/* 顺 DW_AT_type 链剥到基础类型 */
static bool resolve_type(Dwarf_Die *type_die, Dwarf_Die *out)
{
    Dwarf_Die cur = *type_die;
    for (;;) {
        int tag = dwarf_tag(&cur);
        if (tag == DW_TAG_typedef || tag == DW_TAG_const_type ||
            tag == DW_TAG_volatile_type || tag == DW_TAG_restrict_type) {
            Dwarf_Attribute am;
            Dwarf_Attribute *a = dwarf_attr(&cur, DW_AT_type, &am);
            if (!a) return false;
            Dwarf_Die t;
            if (!dwarf_formref_die(a, &t)) return false;
            cur = t;
            continue;
        }
        break;
    }
    *out = cur;
    return true;
}

static void print_var_value(struct eval_ctx *ctx,
                           Dwarf_Die *var_die, struct location *loc)
{
    /* 取类型 DIE */
    Dwarf_Attribute am;
    Dwarf_Attribute *a = dwarf_attr(var_die, DW_AT_type, &am);
    Dwarf_Die type_die, base;
    if (!a || !dwarf_formref_die(a, &type_die) || !resolve_type(&type_die, &base)) {
        printf("    (无法解析类型)\n");
        return;
    }

    /* 算出类型大小 */
    Dwarf_Word size = 0;
    dwarf_aggregate_size(&base, &size);
    if (size == 0) {
        /* 指针类型等可能没有 byte_size, 默认 8 */
        if (dwarf_tag(&base) == DW_TAG_pointer_type) size = 8;
        else size = 8;
    }
    if (size > 64) size = 64;   /* 教学工具, 限长 */

    /* 取出原始字节 */
    unsigned char buf[64] = {0};
    uint64_t regval = 0;

    if (loc->kind == LOC_REG) {
        regval = dwarf_reg_value(loc->reg, ctx->regs);
        memcpy(buf, &regval, size > 8 ? 8 : size);
        printf("    [位置] 寄存器 %d\n", loc->reg);
    } else if (loc->kind == LOC_ADDR) {
        read_mem(ctx->pid, loc->addr, buf, size);
        printf("    [位置] 内存 @ %#lx\n", loc->addr);
    } else if (loc->kind == LOC_VALUE) {
        regval = loc->value;
        memcpy(buf, &regval, size > 8 ? 8 : size);
        printf("    [位置] 常量/计算值\n");
    } else {
        printf("    (变量无可用位置, 可能已被优化掉)\n");
        return;
    }

    /* 按类型展示 */
    int tag = dwarf_tag(&base);
    Dwarf_Attribute enc_am;
    Dwarf_Word encoding = 0;
    if (dwarf_attr(&base, DW_AT_encoding, &enc_am))
        dwarf_formudata(&enc_am, &encoding);

    printf("    [类型] ");
    switch (tag) {
        case DW_TAG_base_type:
            switch (encoding) {
                case DW_ATE_signed: {
                    int64_t v = 0; memcpy(&v, buf, size);
                    printf("signed int%d = %lld\n", (int)size*8, (long long)v);
                    break;
                }
                case DW_ATE_unsigned: {
                    uint64_t v = 0; memcpy(&v, buf, size);
                    printf("unsigned int%d = %llu\n", (int)size*8, (unsigned long long)v);
                    break;
                }
                case DW_ATE_signed_char:
                    printf("char = %d ('%c')\n", (int)(signed char)buf[0], buf[0]);
                    break;
                case DW_ATE_unsigned_char:
                    printf("unsigned char = %u\n", (unsigned)buf[0]);
                    break;
                case DW_ATE_float: {
                    float f = 0; double d = 0;
                    if (size == 4) { memcpy(&f, buf, 4); printf("float = %g\n", f); }
                    else           { memcpy(&d, buf, size); printf("double = %g\n", d); }
                    break;
                }
                default:
                    printf("base_type(encoding=%llu, size=%llu)\n",
                           (unsigned long long)encoding, (unsigned long long)size);
                    break;
            }
            break;
        case DW_TAG_pointer_type: {
            uint64_t p = 0; memcpy(&p, buf, 8);
            printf("pointer = %#lx\n", (unsigned long)p);
            break;
        }
        default:
            printf("(tag=%d, size=%llu) bytes = ", tag, (unsigned long long)size);
            for (Dwarf_Word i = 0; i < size; i++) printf("%02x ", buf[i]);
            printf("\n");
            break;
    }
}

/* ------------------------------------------------------------------ */
/* 第八部分: 主流程 -- 串起以上各步                                    */
/* ------------------------------------------------------------------ */
int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "用法: %s <target> <srcfile> <lineno>\n", argv[0]);
        fprintf(stderr, "例:   %s ./target target.c 11\n", argv[0]);
        return 1;
    }
    const char *target  = argv[1];
    const char *srcfile = argv[2];
    int lineno = atoi(argv[3]);

    /* 把 target 解析成绝对路径 (给 /proc/maps 匹配用) */
    char abspath[4096];
    if (!realpath(target, abspath)) die("realpath %s", target);

    /* 1) 打开 ELF + DWARF */
    if (elf_version(EV_CURRENT) == EV_NONE) die("elf_version");
    int fd = open(abspath, O_RDONLY);
    if (fd < 0) die("open %s", abspath);
    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) die("elf_begin");
    Dwarf *dbg = dwarf_begin_elf(elf, DWARF_C_READ, NULL);
    if (!dbg) die("dwarf_begin_elf (目标是否用 -g 编译?)");

    /* 2) 用行号表把 源文件:行 翻译成链接时地址 */
    unsigned long link_addr = addr_for_srcline(dbg, srcfile, lineno);
    printf("[DWARF] %s:%d -> 链接地址 %#lx\n", srcfile, lineno, link_addr);

    /* 3) fork 子进程, 让它请求被跟踪并 exec 目标程序 */
    pid_t child = fork();
    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        personality(ADDR_NO_RANDOMIZE); /* 关掉 ASLR, 简化地址预测 (可选) */
        execl(abspath, target, (char *)NULL);
        die("execl %s", abspath);
    }

    /* 4) 等子进程在 exec 处停下 (内核会让它发 SIGTRAP) */
    int status;
    waitpid(child, &status, 0);
    if (!WIFSTOPPED(status)) die("子进程未按预期停下");

    /* 5) 算 load bias, 得到运行时断点地址 */
    unsigned long bias = load_bias_of_elf(child, abspath);
    unsigned long rt_addr = link_addr + bias;
    printf("[LOAD ] bias = %#lx, 运行时断点地址 = %#lx\n", bias, rt_addr);

    /* 6) 在运行时地址处插 INT3 */
    struct breakpoint bp = {.addr = rt_addr};
    set_bp(child, &bp);
    printf("[BP   ] 已在 %#lx 写入 0xCC (原字节 %#02x)\n",
           rt_addr, (unsigned)(bp.orig & 0xff));

    /* 7) 放子进程继续跑, 直到命中断点 (SIGTRAP) */
    ptrace(PTRACE_CONT, child, NULL, NULL);
    waitpid(child, &status, 0);
    if (WIFEXITED(status)) { printf("子进程直接退出了, 没命中断点\n"); return 0; }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP)
        die("子进程以信号 %d 停下, 不是断点", WSTOPSIG(status));
    printf("[HIT  ] 命中断点!\n");

    /* 8) 取寄存器, 把 RIP 回退到断点地址, 恢复原指令 */
    struct user_regs_struct regs;
    get_regs(child, &regs);
    /* INT3 执行后 RIP = 断点+1, 这里回退一字节 */
    unsigned long hit_pc = regs.rip - 1;
    regs.rip = hit_pc;
    set_regs(child, &regs);
    clear_bp(child, &bp);
    printf("[REG  ] rip=%#lx rbp=%#lx rsp=%#lx\n",
           (unsigned long)regs.rip, (unsigned long)regs.rbp, (unsigned long)regs.rsp);

    /* 9) 准备求值上下文: PC 用链接时地址 (DWARF/CFI 都是链接时地址) */
    struct eval_ctx ctx;
    ctx.pid = child;
    ctx.regs = &regs;
    ctx.dbg = dbg;
    ctx.elf = elf;
    ctx.rt_pc = hit_pc;            /* 运行时 PC */
    ctx.pc = hit_pc - bias;        /* 链接时 PC */
    ctx.frame_base = 0;
    ctx.frame_base_ok = false;

    /* 选 CFI: 优先 .debug_frame (地址为链接时), 否则用 .eh_frame (地址为运行时) */
    ctx.cfi = dwarf_getcfi(dbg);
    ctx.cfi_is_eh = false;
    if (!ctx.cfi) {
        ctx.cfi = dwarf_getcfi_elf(elf);
        ctx.cfi_is_eh = true;
    }

    /* 先找到 PC 所在的函数 DIE, 算帧基址 */
    /* 复用 collect 的扫描逻辑太重, 这里直接再扫一次拿函数 DIE */
    Dwarf_Die func_die;
    bool found_func = false;
    {
        Dwarf_CU *cu = NULL, *next;
        while (dwarf_get_units(dbg, cu, &next, NULL, NULL, NULL, NULL) == 0) {
            cu = next;
            Dwarf_Die cudie;
            if (dwarf_cu_info(cu, NULL, NULL, &cudie, NULL, NULL, NULL, NULL) != 0) continue;
            Dwarf_Die child_d;
            if (dwarf_child(&cudie, &child_d) != 0) continue;
            do {
                if (dwarf_tag(&child_d) == DW_TAG_subprogram &&
                    pc_in_die_range(&child_d, ctx.pc)) {
                    func_die = child_d; found_func = true;
                }
            } while (dwarf_siblingof(&child_d, &child_d) == 0);
            if (found_func) break;
        }
    }
    if (found_func) {
        ctx.frame_base = compute_frame_base(&ctx, &func_die);
        ctx.frame_base_ok = true;
        const char *fn = dwarf_diename(&func_die);
        printf("[FUNC ] %s  frame_base=%#lx (linktime PC=%#lx)\n",
               fn ? fn : "?", ctx.frame_base, ctx.pc);
    } else {
        printf("[FUNC ] 未找到包含 PC 的函数 DIE\n");
    }

    /* 10) 收集该 PC 作用域内的所有局部变量 */
    struct var_list vl = {0};
    collect_vars_at(dbg, ctx.pc, &vl);
    printf("[VARS ] 作用域内局部变量 %zu 个:\n", vl.n);

    /* 11) 逐个求值位置 + 读内存, 打印值 */
    for (size_t i = 0; i < vl.n; i++) {
        printf("  %s:\n", vl.items[i].name);
        struct location loc = eval_var_location(&ctx, &vl.items[i].die);
        print_var_value(&ctx, &vl.items[i].die, &loc);
    }

    /* 12) 收尾: 让子进程正常跑完 (断点已恢复, 直接 detach) */
    ptrace(PTRACE_DETACH, child, NULL, NULL);
    waitpid(child, &status, 0);

    if (ctx.cfi_is_eh && ctx.cfi) dwarf_cfi_end(ctx.cfi);
    dwarf_end(dbg);
    elf_end(elf);
    close(fd);
    return 0;
}
