# lib_math_security

可移植 C11 数学与安全原型库，包含 `lib_math`、`lib_security`、用户态测试及 Linux 内核外部模块桥接。核心实现不依赖第三方密码库；libsodium 只用于独立差分测试。

**当前状态：工程原型，不是经过安全审计的生产密码产品。** 本次为实质性重写，通用信封与流格式升级为 v2；旧 v1 密文会被明确拒绝，不声称向后兼容。

## 目录

- `lib_math/include/lifox_math.h`、`lib_math/src/lifox_math.c`
  - SHA-256、ChaCha20、HChaCha20、CSPRNG 注入边界。
  - GF(2) 64×64 矩阵、PFR 定点能量、Thue–Morse 调度、簇调度。
  - MMR/综合征完整性摘要、Floyd 无放回子集采样、TC 风格组合器。
- `lib_math/include/lifox_fourier.h`、`lib_math/src/lifox_fourier.c`
  - 有界内存、回调驱动的离核 DFT；输入和输出可由文件或分页存储提供。
  - `block_size` 只限制输出暂存区，不把超过内存容量的大数组整体载入。
  - 这是数值变换/预处理工具，不是密码随机源、密钥生成器或安全证明。
- `lib_security/include/lifox_security.h`、`lib_security/src/lifox_security.c`
  - XChaCha20-Poly1305、HMAC-SHA256、Poly1305。
  - 实验性加法/XOR 同态负载、v2 通用认证信封。
  - 四叶 Merkle/Winternitz 有状态签名原型。
  - 分块认证流、原子替换式文件适配、NUL 结尾字符串适配。
- `lib_math/kernel/`、`lib_security/kernel/`
  - 可加载、可卸载的外部 `.ko` 模块；初始化时执行自检。
- `tests/`
  - 核心回归、I/O、libsodium 差分及最终验证日志。

## 构建与测试

### 用户态静态库

```sh
make libs
```

输出到 `build/`：`liblifox_math.a`、`liblifox_security.a`。此目标不需要 libsodium。

### 完整 Linux 测试

```sh
# Debian/Ubuntu 测试依赖
apt-get install build-essential pkg-config libsodium-dev
make check
```

依次运行核心、I/O 和 libsodium 差分测试。默认启用 `-Wall -Wextra -Wpedantic -Werror`；`make check` 也会编译 freestanding 对象并检查三个对象文件均已生成。

### Sanitizer 与 freestanding

```sh
make check-sanitize
make freestanding
```

`check-sanitize` 使用 ASan+UBSan 重跑核心、I/O、差分测试。 freestanding 目标将数学核心、傅里叶模块和安全模块分别编译为独立对象，使用 `-DLIFOX_FREESTANDING -ffreestanding -fno-builtin -fno-stack-protector`；文件和字符串适配被排除。安全对象中仅保留对数学模块符号的引用，不引入 libc 未解析符号。

### Linux 内核模块

```sh
make kernel
# 或指定其它内核头文件
make kernel KDIR=/path/to/kernel/build

insmod lib_math/kernel/lifox_math_ext.ko
insmod lib_security/kernel/lifox_integrity.ko
rmmod lifox_integrity
rmmod lifox_math_ext
```

安全模块依赖数学模块导出的符号，必须按上述顺序加载、反向卸载。模块初始化自检失败会拒绝加载。未签名的树外模块会使内核 tainted；这不是自检失败，生产部署仍需按目标系统要求签名。

### Windows 交叉编译

```sh
make windows-cross MINGW_CC=x86_64-w64-mingw32-gcc
```

生成 `build/test_core.exe`、`build/test_io.exe`。本次在 Wine 10.0 中运行通过；**没有声称完成原生 Microsoft Windows 实测**。

### 有界内存傅里叶变换

`lifox_fourier_transform()` 接收按索引读取/写出的回调，并按 `block_size`
分块计算 DFT。适合大数组不能整体驻留内存时的数值预处理；调用方必须保证
读取回调在整个变换期间稳定，且不要让写回覆盖尚未读取的输入。该接口当前是
正确性优先的 O(N²) 有界内存实现，不声称 FFT 级别的复杂度，也不用于改变
OpenSSL/liboqs 的密钥、随机数或编码合同。

## 核心格式与语义

### XChaCha20-Poly1305

- 32 字节密钥、24 字节 nonce、16 字节认证标签。
- HChaCha20 派生子密钥，后接 RFC 8439 ChaCha20-Poly1305。
- AD 和正文均以增量方式进入 Poly1305，不拼接整块 MAC 临时缓冲区。
- 支持完全原地加解密；不支持未定义的部分重叠。
- 同一密钥下 nonce 绝不可复用。

### 通用信封 v2

48 字节头部认证算法、flags、nonce、正文长度和可选 8 字节指纹。算法号：`1=AEAD`，`2=实验性同态负载+AEAD认证`。

解密会验证版本、保留位、flags、长度、认证标签及规范化约束；头部任一字节、正文或标签被改动都会失败。旧 v1 不自动迁移。

### 分块流与文件

- 每块明文最多 32 KiB；每块独立认证，并绑定算法、序号、正文长度及 final 标志。
- 检测块篡改、截断、重排和尾随数据；内存占用不随整个文件增长。
- `nonce == NULL` 时，流加密通过已注入的 CSPRNG 生成 nonce；没有 CSPRNG 会失败。
- 原始流回调可能在最终块到达前释放已经认证的前缀。如果随后发现截断，调用方可能已经看到该前缀。
- 文件接口在同目录写临时文件，完整成功并关闭后才替换目标；认证或 I/O 失败时保留已有目标文件。没有承诺掉电后的目录项持久性。
- 已测试 16 MiB+12345 字节文件及同路径加解密，不再有旧版固定 16 MiB 读入和静默截断。

### 实验性同态负载

- 64 字节块，单个原始负载最多 1024 块（65536 字节）。
- ADD 域支持模 \\(2^{64}\\) 加法和标量缩放；XOR 域支持 XOR 求值。
- 标量 0、非法 flags、非规范长度、计数溢出、nonce/域不匹配均被拒绝。
- 求值通过临时缓冲完成，支持安全别名；失败时不交付半成品输出。
- **原始 payload 不带认证，不是成熟 FHE，也没有安全性形式化证明。** 需要完整性时必须使用 `lifox_hetero_seal/open` 或通用信封。

### 签名原型

- 四个一次性叶签名组成高度 2 的 Merkle 树，每个签名者最多签四条消息。
- 有域分离、消息与公钥绑定、叶耗尽拒绝和可选 8 字节指纹。
- **不是 XMSS，也不是标准 WOTS+。** 不得复制或回滚 `lifox_signer` 快照；这样做可能重放叶索引并破坏一次性签名安全假设。
- 叶耗尽后必须初始化新密钥，不能清零计数继续签名。

### 字符串、完整性与数学组件

- 字符串加密输入以 NUL 结尾；二进制数据必须使用显式长度 buffer API。
- 公开完整性摘要用于结构校验和单块损伤定位；持钥完整性使用 HMAC-SHA256。
- PFR 是统计指标，不是随机性证明。TC、簇调度、GF(2) 层不是独立的密码安全保证。
- 子集采样采用 Floyd 算法，无放回且确定性可复现；不声称实现了某种特定 DPP 分布。

## CSPRNG、内存与并发边界

核心通过 `lifox_math_set_rng()` 接收外部 CSPRNG：

- 用户态调用方必须注入操作系统 CSPRNG；内核桥接注入 `get_random_bytes()`。
- 未注入或 RNG 返回错误时，签名初始化、随机 nonce、需要随机化的同态编码等操作返回 `LIFOX_ERR_RNG`，不退化到固定种子或弱 PRNG。
- 测试中的确定性 RNG 只用于可复现测试，禁止用于生产。
- `lifox_rng_below()` 是旧式无错误通道接口，失败时返回 0；安全决策应使用可报告错误的 `lifox_rng_bytes()`。
- RNG 与分配器钩子为全局状态，应在启动并发前设置一次；签名者状态本身也不支持并发签名。
- `lifox_secure_zero()` 使用 volatile 写清除，但不能清除调用方其它副本、缓存或交换分区。

## 验证结果（2026-12-06）

环境：Debian 13，Linux `6.12.118+deb13-amd64`，GCC 14.2.0，libsodium 1.0.18，MinGW GCC 14，Wine 10.0。原始输出见 `tests/verification/`。

| 项目 | 实际结果 |
|---|---|
| 核心回归 | `CORE_RESULT failures=0` |
| 有界内存傅里叶回归 | `test_fourier` 通过 |
| 流/文件回归 | `IO_RESULT failures=0` |
| libsodium 差分 | XChaCha20-Poly1305 218 组、Poly1305 18 组、ChaCha20 20 组，全部一致 |
| ASan+UBSan | 核心、I/O、差分全部零失败 |
| 畸形输入 | 2000 组固定种子输入；另覆盖逐字节头部篡改、截断、尾随、重排和短读短写 |
| 文件行为 | 大文件、同路径、认证失败保留目标、写失败路径均通过 |
| freestanding | 编译通过；无 libc 未解析依赖 |
| 内核构建 | 两个 `.ko` 使用匹配的运行内核头文件构建通过 |
| 内核运行 | 真实 `insmod` 自检通过，`rmmod` 卸载通过，内核日志记录 pass/unloaded |
| Windows 分支 | MinGW 编译通过；Wine 下核心、I/O 零失败 |

覆盖还包括：空消息、块边界、原地加解密、错 AD/标签/密钥、签名叶耗尽、错误公钥、GF(2) 复合与求逆、摘要损伤定位、同态别名及非法 flags。

### 未验证或不应推断的内容

- 未在原生 Microsoft Windows、其它 CPU 架构或 big-endian 平台实测。
- 未做第三方安全审计、形式化证明、侧信道评估或覆盖率引导的长期模糊测试。
- 未做掉电/崩溃一致性、内核生产负载或并发压力测试。
- `tests/linux_test.log` 与 `tests/win_test.log` 是继承的历史日志，**不是本次重写的新版证据**；新版只看 `tests/verification/`。

## 主要修复

- 通用信封全部安全相关头部字段纳入认证，修复指纹可篡改问题。
- 消除固定 16 MiB 读入、流恰好到上限的 EOF 误判和大文件静默截断。
- 修复可选指纹空指针、GF(2) 复合方向、输出别名及多处整数溢出/长度规范问题。
- Poly1305 与 AEAD 改为增量认证，XChaCha20 构造与 libsodium 独立对齐。
- 文件采用有界内存分块处理及成功后替换；签名改为显式有状态叶管理。
- 外部模块改用 `obj-m`，加入初始化自检、卸载入口、符号依赖和内核栈分配修正。

详细语义以两个公开头文件及实现为准。

## Maintenance log

### 2026-12-19 — freestanding build rule correction

- Changed `make freestanding` to compile `lifox_math.c`, `lifox_fourier.c`, and `lifox_security.c` into three distinct object files. The previous recipe passed both math translation units to one `-c ... -o` invocation, which does not produce separate objects with GCC-compatible drivers.
- Made `make check` depend on `freestanding` and added non-empty-file checks for all three expected outputs. This makes the build-mode regression part of the normal check target.
- Validation actually run for this maintenance change: source and Makefile review only. No compiler invocation or test suite was run in this environment; CI/build validation remains pending.
- Remaining risks: the corrected rules have not yet been exercised with GCC, Clang, or a cross-compiler. This change does not establish that every translation unit is valid in freestanding mode, nor does it make any cryptographic security claim.
