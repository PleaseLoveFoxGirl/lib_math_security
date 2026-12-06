# lib_math_security

本目录是 ms 工程中**完全自研**部分的独立导出，与第三方参考实现（armadillo、mlpack、magma、wolfssl 等）严格分离。

包含：
- `lib_math/`：SHA-256、ChaCha20、GF(2) 矩阵、PFR 定点能量、Thue–Morse 调度、簇突变、正则性摘要、子集采样、TC 组合器。
- `lib_security/`：Poly1305、AEAD、异态加密（加法/标量/XOR 同态）、泛性信封、WOTS+/Merkle 签名、完整性、流式/文件/字符串适配。
- `lib_math/kernel/`、`lib_security/kernel/`：内核桥接与 Kbuild（CSPRNG 接 `get_random_bytes()`，分配器用 `GFP_ATOMIC`）。
- `tests/`：61 项自检用例与双平台日志。

## 构建与测试（用户态）

```sh
gcc -O2 -Wall -Wextra -std=c11 \
  -I lib_math/include -I lib_security/include \
  tests/test_lifox.c lib_math/src/lifox_math.c lib_security/src/lifox_security.c \
  -o tests/test_lifox
./tests/test_lifox
```

Windows（MinGW）需追加 `-ladvapi32`。

## 内核构建

两个 Kbuild 仅编译桥接对象；宿主内核树需提供既有的 `lifox_math.o`、`lifox_crypto.o`、`lifox_memory.o`。已用 linux-headers-6.1.0-50-amd64 实测编译链接通过（`lifox_math_ext.ko`、`lifox_integrity.ko`）。

---

## 1. 设计文档
# 前沿数学驱动的加密内核设计（ms /lib\_math + lib\_security）

本文档是本轮 “先思考、后落地” 的产物：以 8 个前沿数学方向为组合基座，围绕**组合性、互补性、竞争性、竞合性**四条性质，构造可运行、可测试、可进内核的加密原型。所有结论均对应 `lib_math/`、`lib_security/` 中的实际代码与 `tests/` 中的实际断言。

## 0. 四条设计性质



* **组合性（composition）**：小构件可组合成大构件。GF (2) 线性层、铺砌调度、簇突变、DPP 采样都是独立构件，通过统一的 32 字节种子 / 密钥接口拼装。

* **互补性（complementarity）**：不同代数域承担不同任务。XOR 域负责 “可同态异或”，模 2^64 加法域负责 “可同态加法”，两域在同一密钥 /nonce 下共存，由铺砌调度逐块选择。

* **竞争性（competition）**：多个候选算法同时存在并由测试互相证伪。PFR 加法能量作为 “伪随机健康度” 裁判；自检（KAT）失败即拒绝服务，不降级到弱算法。

* **竞合性（co-opetition）**：同一原语同时支持 “合作” 与 “对抗” 两种模式。签名可带 / 不带指纹；完整性校验可用公开指纹（可识别）或 keyed MAC（无指纹、不泄露）；同态求值既可在密文上合作计算，也可在验签时被对抗性检验。

## 1. 八个前沿方向 → 八个可落地机制



| # | 前沿方向              | 落地机制                                                        | 代码位置                                   | 安全角色                   |
| - | ----------------- | ----------------------------------------------------------- | -------------------------------------- | ---------------------- |
| 1 | 矩阵乘法复杂度           | 64×64 GF (2) 分块线性层：矩阵乘、求逆、作用，全部 O (64^2/64) 字操作             | `lifox_gf2m_*`                         | 可逆白盒混淆层；乘法可验证（A・A⁻¹=I） |
| 2 | 多项式 Freiman–Ruzsa | 加法能量（卷积）作为密钥流 “结构化程度” 度量，归一化比值≈1 为随机                        | `lifox_pfr_*`                          | 伪随机健康检查；区分器式自检         |
| 3 | 非周期铺砌（einstein 帽） | Thue–Morse 词（按 popcount 奇偶生成，非周期）前 4096 位作为调度字，驱动逐块域选择 / 索引 | `lifox_tiler_*`                        | 消除周期性重合；域选择不可预测        |
| 4 | 正则性结构             | 多尺度 “残差 / 综合征” 完整性：Merkle 山脉根 + 模 2^31−1 综合征，可定位单块损坏        | `lifox_regularity_*`                   | 完好性校验与损坏定位             |
| 5 | 可积概率              | 基于 PRF 权重的 reservoir 采样（DPP 风格），可复现、无偏子集选择                  | `lifox_sample_subset`                  | 阈值共享 / 随机子集的可验证采样      |
| 6 | 簇代数               | Y - 系统式突变（模 2^64 求逆）驱动的密钥扩展调度，确定性强雪崩                        | `lifox_cluster_*`                      | 密钥扩展 / 域分离调度           |
| 7 | 拓扑循环同调（TC）        | 循环迹式组合哈希（8×64 位状态、循环旋转吸收），作为域分离 / 指纹组合器                     | `lifox_tc_hash`                        | 非密码学组合器；域分离与调试指纹       |
| 8 | 可积概率（续）           | 与 1、5 组合：GF (2) 分块 + DPP 采样构成 “可积组合层”，用于置换与抽样               | `lifox_sample_subset` + `lifox_gf2m_*` | 置换 / 采样的组合器            |

> 说明：第 8 项与第 5 项在需求中重复出现，这里显式去重并把 “可积” 拆成 “采样（5）” 与 “分块组合（1+5）” 两层，避免同一机制被重复计算。

## 2. 加密构造（lib\_security）

### 2.1 传输层 AEAD

ChaCha20 + Poly1305（RFC 8439 结构），32 字节密钥、24 字节 nonce、16 字节 tag。KAT 覆盖 SHA-256、ChaCha20 首块、Poly1305 标签。

### 2.2 异态加密（heteromorphic）

同一密钥 /nonce 下，明文按 64 字节分块，每块由铺砌调度选择一个代数域：



* **XOR 域**：`c = m ⊕ k`（k 为 ChaCha20 密钥流），支持无限次密文异或：`c1⊕c2 = m1⊕m2`。

* **ADD 域**：`c = (m + k + r) mod 2^64`（按 8 字节字），r 为公开随机化子；支持密文加法：`Σci = Σmi + n·k + Σri`，解密方用 `n·k + Σri` 还原。

* **混合**：两域共存，`lifox_hetero_eval_add` 按域逐块执行 XOR 或加法，输出仍是合法 payload。

* **泛性加解密**：`lifox_generic_encrypt/decrypt` 用 1 字节算法号（1=AEAD，2 = 异态）分发，一次解密调用自动识别两种格式，即 “加密泛性解密 / 解密泛性加密”。

### 2.3 指纹 / 无指纹



* **有指纹验签**：签名尾部附 8 字节公钥指纹，验签时校验 “签名所属公钥”，防止错配公钥。

* **无指纹验签**：签名不含指纹，验证方需显式持有公钥；适合隐私敏感场景。

* **有指纹完好性**：公开摘要（Merkle 根 + 综合征）可公开传播、可识别数据。

* **无指纹完好性**：HMAC-SHA256，只有持钥方可校验，不泄露数据指纹。

### 2.4 签名

WOTS+（Winternitz 4 位，66 条链）+ 高度 2 的 Merkle 树（4 片叶子），抗量子、无椭圆曲线依赖；签名固定长度，验证只需 SHA-256。

### 2.5 I/O 与流



* 文件：`lifox_file_encrypt/decrypt`（FILE\*，Windows/Linux 通用）。

* 字符串：显式长度，支持二进制安全。

* 流：`lifox_stream` 回调（read/write + ctx），可对接 socket、内存、内核页。

## 3. 内核纳入方式



* `lib_math/`、`lib_security/` 的核心实现为 freestanding：仅依赖 `stdint.h/stddef.h` 与本地 `memcpy/memset`，可用 `-ffreestanding -nostdlib -c` 编译（已验证）。

* `lib_math/Kbuild`、`lib_security/Kbuild` 提供 `obj-y` 接入片段；内核侧 CSPRNG 通过 `lifox_math_set_rng()` 注入（内核用 `get_random_bytes`），未注入时拒绝产出随机数，绝不退化到弱 PRNG。

* `lifox-lib-math/kernel/lifox_math_ext.c`、`lifox-lib-security/kernel/lifox_integrity.c` 作为内核适配层，直接复用上述实现。

## 4. 原型边界（诚实声明）



* 异态加密的 ADD 域是 “固定 nonce 掩码 + 公开随机化子” 的部分同态，可无限次加法 / 异或，但不支持乘法； nonce 复用会破坏安全性，接口强制每次加密使用新 nonce。

* TC 哈希与簇突变是**调度 / 组合器**，不是密码学原语；机密性与完整性只依赖 SHA-256、ChaCha20、Poly1305、HMAC。

* PFR 能量是统计健康度指标，不构成安全性证明。
---

## 2. 验证报告

# Lifox 前沿数学内核补强报告（lib_math / lib_security）

日期：2026-12-06
范围：`lib_math`、`lib_security`、内核桥接层、Windows/Linux 双平台验证

## 1. 思考成果（8 项，已落库）

设计依据见 `DESIGN_FRONTIER_CRYPTO.md`，8 个前沿方向各自对应一个可落地机制：

| # | 数学方向 | 落地机制 | 代码入口 |
|---|---|---|---|
| 1 | 矩阵乘法复杂度 | GF(2) 上 64×64 分块线性层（可逆采样/求逆/复合） | `lifox_gf2m_*` |
| 2 | 多项式 Freiman–Ruzsa | 字节直方图加法能量（8.24 定点）健康检查 | `lifox_pfr_energy/health` |
| 3 | 非周期铺砌（einstein 帽） | Thue–Morse 非周期调度字驱动逐块域选择 | `lifox_tiler_*` |
| 4 | 正则性结构 | MMR + 综合征（syndrome）完整性摘要与损伤定位 | `lifox_regularity_*` |
| 5 | 可积概率（采样） | reservoir 子集采样（可积权重） | `lifox_sample_subset` |
| 6 | 可积概率（分块组合） | 簇突变密钥调度（cluster mutation） | `lifox_cluster_*` |
| 7 | 簇代数 | 簇代数式 y 变量突变与派生 | `lifox_cluster_mutate/derive` |
| 8 | 拓扑循环同调 TC | 循环迹组合器哈希（trace combinator） | `lifox_tc_hash` |

组合关系：GF(2) 线性层与簇调度构成"互补"（扩散 vs 密钥演化）；PFR 与正则性摘要构成"竞争"（随机性健康 vs 结构完整性）；Thue–Morse 与 TC 组合器构成"竞合"（调度不可预测 vs 组合不可区分）。

## 2. 补强改写内容

### 2.1 lib_math
- SHA-256 大端输出修正（此前误用小端写出）。
- ChaCha20 按 RFC 8439 实现，KAT 对齐。
- 新增 GF(2) 矩阵：随机可逆、求逆、乘法、秩、作用。
- PFR 能量改为 8.24 定点整数实现（内核禁用 SSE/FP，原 double 版本无法进 ring 0）。
- Thue–Morse 调度器：移除未使用的 4KB 调度字缓存，栈占用从约 4.4KB 降至数十字节。
- 正则性摘要：内核态改用 `kmalloc(GFP_ATOMIC)` 临时对象，避免 6.5KB 栈帧。
- 全部源码 `-ffreestanding -nostdlib` 编译通过，无 libc 依赖。

### 2.2 lib_security
- Poly1305 末块 0x01 填充位置修正（RFC 8439 2.5.2 KAT 通过）。
- AEAD MAC 缓冲区 `adlen+ptlen+48`，修复溢出。
- 签名：WOTS+ 叶种子派生长度由 64 字节修正为 33 字节（`seed||leaf_index`），签名/验证闭环。
- 异态加密：
  - 加法域 `c = m + k + r (mod 2^64)`，`r` 为每块单字随机数；
  - XOR 域 `c = m ⊕ k`，`r` 区改存"密钥层数"，奇数表示仍需解密，偶数表示已由同态求值消去密钥层；
  - 修复 `eval_add/eval_scale` 把 `r` 当 64 字节处理的越界写（改为每块 8 字节）。
- 泛性信封：AEAD 分支补写 `*ptlen`（此前返回 0 但长度未置位，导致字符串/流回环失败）。
- 内核态：默认分配器切换为 `kmalloc/kfree(GFP_ATOMIC)`；文件 I/O 仅在非内核/非 freestanding 下编译。
- 新增内核桥接 API：`lifox_kernel_aead_seal/open`、`lifox_kernel_integrity_digest`。

### 2.3 内核纳入
- `lifox-lib-math/kernel/Kbuild`、`lifox-lib-security/kernel/Kbuild`。
- 桥接层以 `#include` 便携源码方式共享单一实现，CSPRNG 钩子接到 `get_random_bytes()`。
- 导出全部 `lifox_*` 原语供内核其他子系统使用。

## 3. 验证结果

### 3.1 Windows（本机，MinGW gcc 13.2.0）
- 编译：`gcc -O2 -Wall -Wextra -std=c11 ... -ladvapi32`，0 error / 0 warning。
- 测试：61 项全部 PASS，`ALL TESTS PASSED`。
- 日志：`tests/win_test.log`。

### 3.2 Linux（192.168.12.132，Debian 12，gcc 12.2.0，kernel 6.1.0-50-amd64）
- 编译：同上命令，0 error。
- 测试：61 项全部 PASS，`ALL TESTS PASSED`，RC=0。
- 日志：`tests/linux_test.log`。

### 3.3 内核模块（真实内核树构建）
- 安装 `linux-headers-6.1.0-50-amd64` 后，`make -C /lib/modules/$(uname -r)/build M=... modules`。
- 结果：`lifox_math_ext.ko`、`lifox_integrity.ko` 均成功链接（仅 BTF 因缺 vmlinux 跳过，属正常）。

### 3.4 覆盖矩阵
| 验证项 | 用例 | 结果 |
|---|---|---|
| 文件加解密 | `lifox_file_encrypt/decrypt` 回环 | PASS |
| 完好性验证 | 公开摘要、MAC、篡改拒绝、损伤定位 | PASS |
| 可行性验证 | SHA-256/ChaCha20/Poly1305 KAT、selftest | PASS |
| 签名验证 | WOTS+/Merkle 签名、验签、篡改拒绝、指纹双模式 | PASS |
| 字符串 | 加密→解密→`strcmp` 回环 | PASS |
| 输入输出流 | reader/writer 回调流式加解密 200 字节回环 | PASS |
| 异态同态 | 加法、标量乘、XOR 同态求值 | PASS |
| 数学组件 | GF(2)、PFR、Thue–Morse、cluster、subset、TC | PASS |

### 3.5 已修复的可靠性缺陷（回归证据）
1. SHA-256 输出字节序错误 → KAT 对齐。
2. Poly1305 填充位置错误 → RFC 8439 KAT 对齐。
3. AEAD MAC 缓冲区溢出 → 边界用例通过。
4. 签名种子长度错误 → 验签 rc=0。
5. 异态 `r` 区越界写 → 加法/XOR 同态结果精确匹配。
6. 泛性解密未写回长度 → 字符串/流回环通过。
7. 内核态浮点与 4KB 栈帧 → 定点化 + 栈瘦身，模块构建通过。

## 4. 边界与后续
- 异态加密为"部分同态"（加法/标量乘/XOR），不支持任意电路；安全性依赖 ChaCha20 密钥流与 `r` 的随机性，尚未做形式化证明。
- 签名为 WOTS+/Merkle 演示实现（4 叶），生产需扩展叶数与侧信道防护。
- 内核桥接已通过编译与链接，未在目标板做 insmod 运行时验证（当前测试机为容器化 Debian，无加载权限）。
- 下一步：增加差分模糊测试、跨平台 CI、内核态运行时自检。


---

## 3. Windows 测试日志（61/61 PASS）

```text
PASS KAT sha256/chacha20/poly1305
PASS RNG os entropy
PASS AEAD encrypt
PASS AEAD roundtrip
PASS AEAD tamper rejected
PASS Hetero encode ADD
PASS Hetero seal
PASS Hetero open
PASS Hetero roundtrip
PASS Hetero encode m2
PASS Hetero eval add
PASS Hetero eval decode
PASS Hetero additive homomorphism
PASS Hetero encode XOR
PASS Hetero encode XOR m2
PASS Hetero XOR eval
PASS Hetero XOR decode
PASS Hetero XOR homomorphism
PASS Scale encode
PASS Scale eval
PASS Scale decode
PASS Scale additive homomorphism
PASS Generic AEAD encrypt
PASS Generic auto-decrypt AEAD
PASS Generic fingerprint
PASS Generic hetero encrypt
PASS Generic auto-decrypt hetero
PASS Sig keypair
PASS Sig sign fp
PASS Sig verify fp
PASS Sig sign no-fp
PASS Sig verify no-fp
PASS Sig tamper rejected
PASS Integrity public digest
PASS Integrity public verify
PASS Integrity damage localization
PASS Integrity MAC
PASS Integrity MAC verify
PASS Integrity MAC tamper
PASS File write input
PASS File encrypt
PASS File decrypt
PASS File roundtrip
PASS String encrypt
PASS String roundtrip
PASS Stream encrypt
PASS Stream roundtrip
PASS PFR sample
PASS PFR random pass
PASS PFR structured fail
PASS GF2 random
PASS GF2 inverse
PASS GF2 multiply
PASS GF2 A*A^-1=I
PASS Tiler no short period
PASS Tiler deterministic
PASS Cluster deterministic
PASS Cluster seed separation
PASS Subset sampling
PASS TC hash deterministic
PASS TC hash domain separation
ALL TESTS PASSED
tag=15cc895d6fd22a371f4764b1074ef055

```

---

## 4. Linux 测试日志（61/61 PASS）

```text
PASS KAT sha256/chacha20/poly1305
PASS RNG os entropy
PASS AEAD encrypt
PASS AEAD roundtrip
PASS AEAD tamper rejected
PASS Hetero encode ADD
PASS Hetero seal
PASS Hetero open
PASS Hetero roundtrip
PASS Hetero encode m2
PASS Hetero eval add
PASS Hetero eval decode
PASS Hetero additive homomorphism
PASS Hetero encode XOR
PASS Hetero encode XOR m2
PASS Hetero XOR eval
PASS Hetero XOR decode
PASS Hetero XOR homomorphism
PASS Scale encode
PASS Scale eval
PASS Scale decode
PASS Scale additive homomorphism
PASS Generic AEAD encrypt
PASS Generic auto-decrypt AEAD
PASS Generic fingerprint
PASS Generic hetero encrypt
PASS Generic auto-decrypt hetero
PASS Sig keypair
PASS Sig sign fp
PASS Sig verify fp
PASS Sig sign no-fp
PASS Sig verify no-fp
PASS Sig tamper rejected
PASS Integrity public digest
PASS Integrity public verify
PASS Integrity damage localization
PASS Integrity MAC
PASS Integrity MAC verify
PASS Integrity MAC tamper
PASS File write input
PASS File encrypt
PASS File decrypt
PASS File roundtrip
PASS String encrypt
PASS String roundtrip
PASS Stream encrypt
PASS Stream roundtrip
PASS PFR sample
PASS PFR random pass
PASS PFR structured fail
PASS GF2 random
PASS GF2 inverse
PASS GF2 multiply
PASS GF2 A*A^-1=I
PASS Tiler no short period
PASS Tiler deterministic
PASS Cluster deterministic
PASS Cluster seed separation
PASS Subset sampling
PASS TC hash deterministic
PASS TC hash domain separation
ALL TESTS PASSED
tag=58422b826799508df987f3f9176ff0a2

```

