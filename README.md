# ptrace_dbg —— 用 ptrace + DWARF 复刻 GDB 的断点与变量读取

这个目录里有一个最小可工作的调试器 `ptrace_dbg.c`，它演示了 GDB
"在源码某行下断点、断点命中后读出局部变量值"背后的完整机制。

## 编译与运行

```bash
make                              # 编译 target(被调试程序) 和 ptrace_dbg
./ptrace_dbg ./target target.c 11 # 在 target.c 第 11 行下断点
```

期望输出（关键部分）：

```
[DWARF] target.c:11 -> 链接地址 0x401160
[BP   ] 已在 0x401160 写入 0xCC (原字节 0x8b)
[HIT  ] 命中断点!
[FUNC ] compute  frame_base=0x7fffffffd720
  x: signed int32 = 15
  y: signed int32 = 14
  z: signed int32 = 29
```

被调试程序 `target.c` 必须用 `-g -O0` 编译（`-g` 生成 DWARF 调试信息，
`-O0` 不优化，局部变量都老老实实放在栈上）。PIE 与非 PIE 都支持。

---

## 一、整体流程一览

```
  源文件:行号  ──DWARF 行号表──▶  链接时地址
                                      │
                                      │  + load bias
                                      ▼
                                  运行时地址  ──ptrace POKETEXT 写 0xCC──▶ 软件断点
                                      │
                            子进程继续运行, 命中 INT3 -> SIGTRAP
                                      │
                                      ▼
                         ptrace GETREGS 取 rip/rbp/rsp…
                                      │
                                      ▼
       DWARF DIE 树: 找 rip 所在函数 → DW_AT_frame_base → CFA → 帧基址
                                      │
                                      ▼
       遍历作用域里的 DW_TAG_variable, 解析 DW_AT_location 位置表达式
                                      │
                                      ▼
          (变量地址 = 帧基址 + 偏移)  ──ptrace PEEKDATA──▶  变量值
```

下面逐步拆解，并指向 `ptrace_dbg.c` 里对应的代码。

---

## 二、设置源码级断点

### 1. 把 "源文件:行" 翻译成机器地址

编译器在 `.debug_line` 段里存了一张 **行号表**：每一行源码对应哪些机器地址。
`ptrace_dbg.c` 用 libdw 的 `dwarf_getsrc_file()` 直接按文件名+行号查表：

```
addr_for_srcline()        ptrace_dbg.c: 第三部分
  dwarf_getsrc_file(dbg, srcfile, lineno, 0, &srcs, &nsrcs)
  dwarf_lineaddr(pick, &addr)
```

用 `readelf --debug-dump=decodedline target` 可以看到这张表。

### 2. 处理加载偏移 (load bias)

DWARF 里存的是 **链接时地址**。如果目标是 PIE，运行时实际加载地址会因 ASLR
而不同，差值就是 `bias`：

```
runtime_addr = dwarf_addr + bias
```

`load_bias_of_elf()` 做法：
- 读 ELF 的第一个可执行 `PT_LOAD` 的 `p_vaddr`（链接基址）；
- 读 `/proc/<pid>/maps` 取第一段可执行映射的起点（运行时基址）；
- `bias = map_start - p_vaddr`。

### 3. 写入 INT3 (0xCC)

x86 的软件断点就是把目标地址处那条指令的首字节改成 `0xCC`（INT3）。
进程执行到这里会陷入内核并收到 SIGTRAP，调试器借机接管。

```
set_bp()                  ptrace_dbg.c: 第二部分
  peek_word(pid, addr)            // ptrace PEEKTEXT 读 8 字节
  poke_word(pid, addr, (orig & ~0xff) | 0xCC)   // 只改最低字节
```

注意 ptrace 读写内存以 **word(8字节)** 为单位，所以要把其余 7 字节原样保留。

---

## 三、断点命中后的处理

### 4. 等 SIGTRAP，回退 RIP

```
ptrace(PTRACE_CONT, child, ...)
waitpid(...)                        // 等到 WIFSTOPPED && SIGTRAP
get_regs();                         // PTRACE_GETREGS
rip = rip - 1;                      // INT3 执行后 rip 已 +1, 要回退
set_regs();
clear_bp();                         // 把原字节写回去
```

### 5. PC 用链接时地址查 DWARF

寄存器里的 `rip` 是运行时地址；而 DWARF / CFI 用的都是链接时地址：
`linktime_pc = rip - bias`。后续所有 DWARF 查询都用这个链接时 PC。

---

## 四、读取断点处的局部变量（核心难点）

这一步分三层，从下往上倒推：

### 第 1 层：变量在哪里？—— DW_AT_location 位置表达式

每个 `DW_TAG_variable`（或形参 `DW_TAG_formal_parameter`）DIE 都有一个
`DW_AT_location` 属性，它的值是一个 **位置表达式**（一个栈式字节码）。
`-O0` 下最常见的形式是：

```
DW_OP_fbreg <off>     // 变量在 "帧基址 + off" 处的内存里
```

例如 `target.c` 里 `a` 的位置是 `DW_OP_fbreg: -36`，意思是
`变量 a 的地址 = 帧基址 - 36`。

所以问题归结为：**帧基址是多少？**

### 第 2 层：帧基址是多少？—— DW_AT_frame_base

所在函数 DIE 有个 `DW_AT_frame_base` 属性，也是一个位置表达式。
GCC `-O0` x86-64 上几乎总是：

```
DW_OP_call_frame_cfa    // 帧基址 = CFA
```

即"帧基址等于调用帧地址 CFA"。于是问题又归结为：**CFA 是多少？**

```
compute_frame_base()    ptrace_dbg.c: 第六部分
  dwarf_attr(func_die, DW_AT_frame_base)
  dwarf_getlocation(...)    // 解码成 Dwarf_Op 序列
  // 遇到 DW_OP_call_frame_cfa 就去算 CFA
```

### 第 3 层：CFA 是多少？—— CFI (.debug_frame / .eh_frame)

CFA（Canonical Frame Address）由 **调用栈帧信息 CFI** 给出。CFI 描述了
"在函数的每一条指令处，CFA 如何由寄存器算出"。

对标准 x86-64 序言（`push rbp; mov rbp,rsp`），在 prologue 之后：

```
CFA = rbp + 16        // rbp 指向保存的旧 rbp, +8 是返回地址, +16 即调用前的栈顶
```

libdw 提供：

```
compute_cfa()          ptrace_dbg.c: 第六部分
  cfi = dwarf_getcfi(dbg)         // 优先 .debug_frame
  if (!cfi) cfi = dwarf_getcfi_elf(elf)   // 退而用 .eh_frame
  dwarf_cfi_addrframe(cfi, pc, &frame)    // 取 pc 那一帧的规则
  dwarf_frame_cfa(frame, &ops, &n)        // 拿到 CFA 表达式, 典型 DW_OP_breg6, 16
  // 求值: CFA = reg_value(rbp) + 16
```

> **关键坑**：libdw 是从 ELF *文件*里读 CFI 的，FDE 里的地址都是 **链接时地址**
> （`.eh_frame` 用 pcrel 编码，相对 section 的 sh_addr 解码，仍是链接时）。
> 所以 `dwarf_cfi_addrframe` 必须传 **链接时 PC**，不是运行时 PC。
> PIE 下两者不同，传错会查不到帧。本工具在 PIE 下也验证通过。

`rbp` 的值来自第 4 步的 `PTRACE_GETREGS`。

### 把三层串起来求变量地址

```
eval_var_location()    ptrace_dbg.c: 第六部分 (一个栈式求值器)
  // 处理 DW_OP_fbreg, DW_OP_bregN, DW_OP_call_frame_cfa,
  //       DW_OP_deref, DW_OP_plus_uconst, DW_OP_regN, DW_OP_stack_value ...
```

对 `a`：
```
DW_OP_fbreg -36
  → addr = frame_base + (-36)
  → frame_base = CFA = rbp + 16
  → rbp = 0x7fffffffd710
  → addr = 0x7fffffffd710 + 16 - 36 = 0x7fffffffd6fc
```

### 找出"在作用域内"的变量

DWARF 用一棵 DIE 树描述程序结构：

```
DW_TAG_compile_unit
  DW_TAG_subprogram (函数, low_pc/high_pc 标出地址范围)
    DW_TAG_formal_parameter (形参)
    DW_TAG_variable         (局部变量)
    DW_TAG_lexical_block ({ ... } 词法块, 也有地址范围)
      DW_TAG_variable ...
```

给定 PC，沿 `low_pc <= PC < high_pc` 的子树往下走，收集遇到的
`DW_TAG_variable` / `DW_TAG_formal_parameter`，就是该 PC 处所有在作用域内的变量：

```
collect_vars_at() / scan_scope()   ptrace_dbg.c: 第五部分
```

### 读出值并按类型打印

```
print_var_value()     ptrace_dbg.c: 第七部分
  dwarf_formref_die(DW_AT_type) -> 类型 DIE
  dwarf_peel_type / 手动剥 typedef/const
  dwarf_aggregate_size -> 类型大小
  // LOC_ADDR: read_mem(pid, addr, buf, size)   // ptrace PEEKDATA
  // LOC_REG:  寄存器值
  // 按 DW_TAG_base_type 的 encoding 打印 signed/unsigned/float/char
```

---

## 五、对应到 GDB

| GDB 行为                         | 本工具对应                     |
|----------------------------------|-------------------------------|
| `break target.c:11`              | 行号表查地址 + 写 0xCC         |
| 命中断点                          | wait SIGTRAP, 回退 RIP         |
| `info locals`                    | 遍历 DIE 作用域                |
| 读变量 `print x`                 | 位置表达式求值 + ptrace 读内存 |
| 维护"帧基址/CFA"                 | DW_AT_frame_base + CFI         |

真正的 GDB 还多做：location list（变量存活区间）、`DW_OP_GNU_entry_value`、
跨帧求值、表达式求值器、硬件断点、共享库符号表、inferior 线程管理等。
本工具刻意只保留最核心的一条链路，便于理解。

---

## 六、文件清单

- `target.c`        被调试示例程序（`compute`/`main`，含局部变量 x/y/z）
- `ptrace_dbg.c`    调试器本体，分八部分注释
- `Makefile`        `make` 编译，`make run` 直接运行示例

## 七、自己动手验证

```bash
readelf --debug-dump=info target | grep -A20 'DW_AT_name.*compute'
        # 看 frame_base=DW_OP_call_frame_cfa, 各变量 DW_OP_fbreg 偏移
readelf --debug-dump=frames target | grep -A8 'compute'
        # 看 CFA 规则: def_cfa_register r6(rbp), offset 16
readelf --debug-dump=decodedline target
        # 看行号表: 源码行 <-> 地址
```

把这些信息和 `ptrace_dbg` 的输出对照，就能把"源码行→地址→断点→寄存器→
CFA→帧基址→变量地址→变量值"这条链路完全看清。
