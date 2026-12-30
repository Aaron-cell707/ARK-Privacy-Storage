# ARK-PS · ARK Privacy Storage

> 一个用 Rust 编写的**单文件加密归档容器**：自定义 `v4` 落盘格式，把文件切成带 128 位随机 ID 的碎片、逐块 zstd 压缩后用 XChaCha20-Poly1305 认证加密并**物理乱序**写入，在 10 GiB 级归档上实现**增量追加不重写整包**与**单文件亚秒级随机提取**——并配有一个不依赖 GUI 的独立离线恢复工具。

[![Rust](https://img.shields.io/badge/Rust-1.92-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri 2](https://img.shields.io/badge/Tauri-2.13-blue?logo=tauri&logoColor=white)](https://tauri.app/)
[![React 19](https://img.shields.io/badge/React-19.3-61dafb?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178c6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Format](https://img.shields.io/badge/format-v4_ARKPS4-lightgrey)](docs/ARCHITECTURE.md)
[![Version](https://img.shields.io/badge/version-0.4.0--rc.3.1-yellow)](#-版本与成熟度声明)
[![License](https://img.shields.io/badge/License-Apache--2.0-green)](LICENSE)

**状态**：`0.4.0-rc.3.1` 个人工程候选版 · `PRODUCTION_READY = NO` · `THIRD_PARTY_CRYPTO_AUDIT = PENDING` · 未做代码签名
**先读**：[`docs/SECURITY-AND-LIMITATIONS.md`](docs/SECURITY-AND-LIMITATIONS.md) —— 这个项目**不**提供什么，写得比它提供什么更重要。

---

## 目录

- [为什么做这件事](#为什么做这件事)
- [核心特性](#核心特性)
- [架构](#架构)
- [仓库模块结构](#仓库模块结构)
- [实测工程表现](#实测工程表现)
- [安全边界与非目标](#安全边界与非目标)
- [构建与运行](#构建与运行)
- [格式速览](#格式速览)
- [版本与成熟度声明](#版本与成熟度声明)

---

## 为什么做这件事

主流加密压缩工具（包括我最初打算复用的 ZAR 0.20.0）在这三件事上同时失败：

1. **`add` 会 staging 一份全量副本** —— 向 10 GiB 归档加 10 MiB 新数据，实测写出 **7.00 GB**（放大 668×）。
2. **块序号是连续的、帧头是明文** —— 交换两个物理块后校验直接失败或泄露顺序，格式根本不容忍乱序。
3. **页认证 ≠ 归档认证** —— 以 SQLCipher 为原型的方案对数据库**页**做 HMAC，但不认证「块 ↔ 文件 ↔ 偏移」的绑定；交换两段密文 payload 后，它**静默返回错误数据**。

所以我重写了格式层：保留被攻击测试证明过的密码学骨架（AEAD 语义、AAD 设计、Argon2id 包裹、提交与崩溃语义），把布局层换成**随机碎片 ID + 乱序写入 + 追加式提交**。四路线（ZAR / SQLCipher / zpaqfranz / 7-Zip）的逐条打分与否决理由见 [`docs/ARCHITECTURE.md` 第 9 节](docs/ARCHITECTURE.md)。

---

## 核心特性

| | 特性 | 实现要点 |
| --- | --- | --- |
| 🧩 | **文件碎片化与物理乱序** | 每个数据块分配 `random_array::<16>()` 生成的 **128 位随机 block id**；在 `shuffle_window`（默认 8，上限 4096）缓冲区内随机化落盘顺序，按窗口 flush + fsync。磁盘字节序不再等于逻辑序。 |
| 🔐 | **块级 AEAD + AAD 多重绑定** | XChaCha20-Poly1305。AAD = `header_prefix(96B) ‖ record_type ‖ flags ‖ ciphertext_len(8) ‖ context(16) ‖ frame_offset(8)`，同时绑定**头、块身份、物理偏移**——头部篡改、块交换、跨文件/跨归档搬移、块位移全部被 tag 拒绝。 |
| 🗂️ | **加密索引与文件名** | 逻辑头（文件名、目录树、`随机ID → 偏移`映射表）整体在密文内；无口令时明文扫描 0 命中。`arkps-format` 只做布局，不碰密钥与句柄，解析器可独立测试。 |
| ➕ | **10 GiB 级归档增量追加，不重写整包** | 提交单元 `[data…][index][commit][trailer]` **只在 EOF 追加字节**；10 MiB 追加实测物理写 10,486,989 B，旧数据的**复制 / 重压缩 / 重加密字节数为 0**。 |
| ⚡ | **单文件秒级随机提取** | 每块独立 zstd、无跨块字典，解压状态互不依赖；从 10 GiB 归档取一个 5 MiB 文件 **128–143 ms**，SHA-256 全一致。 |
| 📊 | **实时分块进度 + 1 秒级安全取消** | 取消检查点下沉到**块循环内部**（早期版本只在每个文件开头检查，单文件归档等于不可取消）。10 GiB 任务点取消实测 **890 ms** 内转为「已取消」，半成品按文件身份核验后自动清理。 |
| 🛟 | **独立离线恢复工具** | `arkps-recovery <archive> [--scan-mib N] [--truncate --yes]`：报告最新可信提交、可选截断未提交尾部、逐块校验。走查只读 34 B 帧头，纯 Rust 控制台二进制，不需要源码树、Rustup、Node.js 或前端构建产物。 |
| 🔑 | **口令通道与密钥治理** | 口令只走 `ARKPS_PASS` / `--password-file` / `--password-stdin`，绝不作为 argv 参数、绝不打印或入日志；密钥材料全程 `Zeroizing`；A/B 双槽表 + generation + MAC 让改密中途断电不会留下无有效槽表的归档。 |
| 🚧 | **抗滥用边界** | Argon2id 参数强制区间（`m ∈ [8 MiB, 1 GiB]`、`t ≤ 16`、`p ≤ 8`）＋ 进程级 `96 GiB·pass / 60 s` KDF 预算与串行化闸门，恶意归档无法用满配参数拖垮解锁。 |
| 🧪 | **模糊测试面** | `fuzz/fuzz_targets/` 覆盖 `header_parse` / `commit_parse` / `index_parse` / `path_parse` / `archive_open`，同一批解析器另有确定性冒烟用例进 `cargo test`，没有 fuzz harness 也能回归。 |

---

## 架构

```mermaid
flowchart TD
    A["输入文件<br/>(目录 / 单文件)"] --> B["扫描与排除<br/>输出自身 · 任务临时文件"]
    B --> C["切块 chunk<br/>(默认 1 MiB)"]
    C --> D["zstd 逐块独立压缩<br/>无跨块字典<br/>8B 明文长度前缀置于 AEAD 信封内"]
    D --> E["分配 128 位随机 block id<br/>16 字节随机 ID"]
    E --> F["XChaCha20-Poly1305 加密"]
    F --> F1["AAD 绑定<br/>header 96B + type + flags<br/>+ ct_len + block id + frame_offset"]
    F1 --> G["shuffle window<br/>默认 8 · 上限 4096<br/>窗口内随机化物理顺序"]
    G --> H["EOF 追加写入 DATA 记录<br/>每窗口 flush + fsync"]
    H --> I["写入 INDEX_DELTA / INDEX_FULL<br/>随机 id 映射到偏移<br/>整体在密文内"]
    I --> J["写入 COMMIT 记录 + 48B trailer<br/>trailer 只是发现提示，不是信任根"]
    J --> K{"提交判定"}
    K -->|"AEAD tag 有效"| L["新提交生效<br/>旧密文字节逐字节不变"]
    K -->|"崩溃 / 取消"| M["无有效提交<br/>内容不可见<br/>尾部视为未提交垃圾"]
    M --> N["arkps-recovery<br/>有界窗口扫描, 定位最新可信提交<br/>可选 --truncate"]
    N --> L

    subgraph HDR["容器头 1088 B"]
        direction LR
        H1["核心头 96 B<br/>version · suite · archive id<br/>shuffle_window · KDF 参数 · salt"]
        H2["槽表 A 496 B<br/>4 × 112 B 包裹后 DEK<br/>generation + MAC"]
        H3["槽表 B 496 B<br/>ping-pong 双表<br/>改密中途断电仍可回退"]
    end
    H1 -.->|"96 B 前缀进入每条记录的 AAD"| F1
```

口令侧的密钥层级：

```mermaid
flowchart LR
    P["passphrase"] --> KDF["Argon2id<br/>m: 8 MiB - 1 GiB<br/>t <= 16, p <= 8"]
    KDF --> KEK["KEK"]
    KEK --> HK["HKDF<br/>info = ARKPS-v4 key-wrap"]
    HK --> WRAP["XChaCha20-Poly1305 包裹<br/>AAD = ARKPSKW4 + format<br/>+ archive_id + slot + kdf_id + params"]
    WRAP --> DEK["每归档 DEK (32 B)"]
    DEK --> S1["ARKPS-v4 data"]
    DEK --> S2["ARKPS-v4 index"]
    DEK --> S3["ARKPS-v4 commit"]
    DEK --> S4["ARKPS-v4 slot-table"]
```

> 域分隔字符串同时属于 wrap AAD / HKDF info，因此「为 data 派生的密钥」无法在 index 或 commit 角色里重放。**不自创算法、不自创 KDF**——`arkps-crypto` 只是经过审查的 crate 之上的薄适配层。

---

## 仓库模块结构

| 路径 | 形态 | 职责 |
| --- | --- | --- |
| `crates/arkps-crypto` | lib | Argon2id KDF、XChaCha20-Poly1305、HKDF 域分隔、DEK 包裹、`Zeroizing`、进程级 KDF 预算与串行化 |
| `crates/arkps-format` | lib | **只管布局**：v2/v3/v4 魔数、头/记录/trailer 编解码、边界检查、路径规则；不碰密钥与文件句柄 |
| `crates/arkps-compression` | lib | 逐块独立 zstd；加密前压缩、无跨块状态，保证随机访问时可单块独立解密解压 |
| `crates/arkps-storage` | lib | 单写者契约：路径锁 + `share_mode(0)` 句柄；原子替换；Windows 特有语义 |
| `crates/arkps-core` | lib | 归档引擎：`writer`（追加+提交）、`reader`（索引解析+随机提取）、`record`（帧与 AAD）、`keylife`（DEK 轮换）、`compact`、`error`、`fault` |
| `crates/arkps-cli` | bin | `arkps` 命令行：create / add / extract / list / remove / rename / check / rotate / compact |
| `crates/arkps-recovery` | bin | 独立离线恢复入口，刻意与主 CLI 的参数面解耦 |
| `crates/arkps-bench` | bin | 进程内基准夹具，每行一个 JSON，便于机器拼装报告而不解析散文 |
| `gui/` | Tauri 2 | `arkps-desktop`：React 19 + TypeScript 5.9 + Vite 8 前端，Rust 侧 `arkps-core` 直连 |
| `fuzz/` | cargo-fuzz | 4 个不可信输入解析器 + `archive_open` 的模糊目标 |

> `gui/src-tauri` 用注释显式声明自己**在核心 workspace 之外**：GUI 的构建不可能改变核心 crate 的 feature 统一结果或已审查的 `Cargo.lock`。

---

## 实测工程表现

以下均为本机实测基线数据（warm-cache，冷缓存尚未验证，`COLD_CACHE_VALIDATION = NOT_VERIFIED`）：

| 指标 | 实测结果 | 工程意义 |
| --- | --- | --- |
| **10 GiB 归档取单个 5 MiB 文件** | **128–143 ms**（预算 < 0.4 s），SHA-256 6/6 与源一致 | 随机访问是「打开一张图、看一个文件」这个核心体验的地基。对照组 zpaqfranz 在 226 MiB 成员上要 9.59 s。 |
| **10 MiB 增量追加到 10 GiB 归档** | 物理写 **10,486,989 B**（阈值 30 MiB），耗时 **321 ms**，旧数据**复制 / 重压缩 / 重加密 = 0 字节** | 这是相对上游 ZAR 的 668× 放大（7.00 GB）的根本性反转——旧密文逐字节不变。 |
| **数据处理吞吐** | 10 GiB 创建 35–36 s，均速 **281–291 MiB/s**；512 MiB 任务 1.9 s / **301 MiB/s** | 压缩 + AEAD + 乱序 + fsync 全链路后仍在百 MiB/s 量级，说明流水线没有被逐块 fsync 拖死。 |
| **峰值 RSS** | 10 GiB 创建 **67,744 KB ≈ 66 MiB**；10 MiB 追加 67,716 KB | 同规模操作在 M0 基线是 **8.44 GiB RSS**（随输入线性 ~0.9×）——改成流式分块流水线后降了约 **128 倍**。 |
| **崩溃恢复** | 10 GiB 归档 + 64 MiB 垃圾尾部：**167 ms / RSS 67,652 KB**；正常打开 best 115 ms / avg 182 ms（其中 ~110 ms 是 Argon2id 本身） | 恢复走查只读 34 B 帧头并跳过 48 B trailer，成本有界；正常打开不扫数据区。 |
| **取消响应** | 10 GiB 任务点击取消 → **890 ms** 内转「已取消」，停在 2.4 GiB / 10.0 GiB (24.14%) | 根因很具体：`writer.rs::add_changed` 过去只在**每个文件开头**检查取消，单文件归档等于不可取消；把检查点移进块循环后达成块级响应。诚实补充：在途块仍需落盘，端到端终态可达 6–7 秒。 |
| **安全属性测试** | 10 项攻击用例（块交换、跨文件搬移、跨归档搬移、头部篡改等）全部拒绝；无口令明文扫描 0 命中 | 安全性来自密码学而**不是**来自格式保密——这是设计前提，也是它能被公开审阅的原因。 |
| **自包含修复** | 输出归档放在输入目录内不再失败：扫描排除自身与任务临时文件，其余输入一个不少；输出路径与顶层输入同名则在**建文件之前**拒绝 | 一个真实验收事故驱动的分层修复（CLI 与 GUI 同时生效，20 项回归用例）。 |

---

## 安全边界与非目标

这一节不是免责声明的摆设，而是设计的一部分。完整版（28 条继承限制 + 逐条状态 + 明确不作出的声明）在 [`docs/SECURITY-AND-LIMITATIONS.md`](docs/SECURITY-AND-LIMITATIONS.md)。

**这是一个个人工程项目（`0.4.0-rc.3.1`）。**

- ❌ **未经任何第三方密码学审计** —— `THIRD_PARTY_CRYPTO_AUDIT = PENDING`。没联系审计机构、没提交源码、没购买服务。用的是被审查过的原语，但「用标准原语」不等于「已审计」。
- ❌ **未做代码签名** —— `CODE_SIGNING = NOT_SIGNED`。没有买证书，也没有伪造签名；SmartScreen / 杀软全程未关闭、未绕过。身份只由 SHA-256 与本地构建证据确认。
- ❌ **不抵御整档回滚** —— 一个合法的旧 `.arkps` 依然能正常打开，没有任何外部锚点能揭示「这个归档被更早的版本替换了」。`WHOLE_ARCHIVE_ROLLBACK = KNOWN_LIMITATION`。
- ❌ **不抵御已控制本机的恶意软件** —— 键盘记录、内存读取、调试器、屏幕捕获。口令方案在解锁态下对同机攻击者无解。
- ❌ **不是物理安全擦除** —— 替换/删除文件不会擦除 SSD 块、快照、备份、卷影副本或文件系统日志。
- ❌ **改密与 DEK 轮换不能撤销已流出的旧副本**；轮换本身还是**整档重建**（重新压缩全部保留数据、丢弃历史、需 ~0.95× 归档大小的临时空间）。
- ❌ **元数据仍会泄露** —— 体积、增长曲线、记录数、提交数、KDF 参数与盐都是明文。
- ❌ **未验证**：物理掉电、VM 硬关机、冷缓存、24 小时长稳、干净 VM 离线安装、真实 DPI 切换、可复现/比特可复现构建。
- 🚫 **没有后门，口令不可恢复。** 忘了就是忘了。
- ✅ 同机威胁模型内的路径竞争已收窄但**未消除**：重解析点检查与硬链接创建不是同一个原子句柄操作，`PATH_RACE_RESIDUAL = KNOWN_LIMITATION`。

**因此：不要把它当作对抗专业攻击者的机密数据方案。** 它的价值在于把「本地隐私归档」这件事做成一个可审计、可随机访问、可增量演进的密码学容器，以及整条格式设计—攻击测试—崩溃恢复—吞吐优化的工程闭环。

---

## 构建与运行

### 前置

- Rust `1.92+`（edition 2021）
- 桌面端另需 Node.js `20+`、Tauri 2 的系统依赖（Windows 上为 WebView2 Runtime 与 MSVC 工具链）

### 核心库与命令行

```bash
# 全工作区单元测试（含解析器确定性模糊冒烟用例）
cargo test --workspace

# 发布构建，产出 arkps / arkps-recovery / arkps-bench
cargo build --release
```

```bash
# 口令只走环境变量 / 文件 / stdin，绝不作为命令行参数
export ARKPS_PASS='…'                       # 或 --password-file PATH / --password-stdin

./target/release/arkps create vault.arkps --from ./photos
./target/release/arkps add    vault.arkps ./report.pdf
./target/release/arkps list   vault.arkps
./target/release/arkps extract vault.arkps --include-file 'one-photo.jpg' --to ./out
./target/release/arkps check  vault.arkps
```

### 崩溃 / 部分写入后的独立恢复

```bash
# 只读诊断：报告最新可信提交并逐块校验
./target/release/arkps-recovery vault.arkps --scan-mib 64

# 确认后再丢弃未提交尾部
./target/release/arkps-recovery vault.arkps --scan-mib 64 --truncate --yes
```

恢复工具与被恢复的归档**请分别存放在独立物理介质上**——同一块盘上的两个目录不算独立备份。

### 桌面端（Tauri 2）

```bash
cd gui
npm install
npm run tauri build      # 或 npm run dev + npm run tauri dev 做热更新开发
```

### 模糊测试

```bash
cd fuzz
cargo fuzz run header_parse     # 亦可用 commit_parse / index_parse / path_parse / archive_open
```

> `fuzz/corpus/` 与 `fuzz/artifacts/` 是本地生成物，已在 `.gitignore` 中排除，仓库只保留 fuzz 目标源码。

### 许可与供应链

- 许可证：**Apache-2.0**（见 [`LICENSE`](LICENSE)），与 `Cargo.toml` 中 `license = "Apache-2.0"` 一致。
- 依赖版本由 `Cargo.lock` 锁定。**已知遗留**：锁文件仍包含被 yank 的 `pin-project-lite 0.2.17`、`serde 1.0.229`、`serde_core 1.0.229`；本项目未安装 `cargo deny` / `cargo vet`，许可证与来源审查为人工进行。`cargo audit` / `npm audit` 只比对漏洞库，**没有告警不等于安全**。

---

## 格式速览

| 项 | 值 |
| --- | --- |
| 扩展名 | `.arkps` |
| 魔数 | `ARKPS4\0\0`（v2/v3 魔数保留只读用于迁移，`migrate` 写出新 v4 文件） |
| `format_version` | `4` |
| 套件标识 | `SUITE_XCHACHA_ARGON2_ZSTD` |
| 头长度 | `HEADER_V4_LEN = 1088 B` = 核心头 `96 B` + 槽表 A `496 B` + 槽表 B `496 B` |
| 记录类型 | `DATA(1)` / `INDEX_DELTA(2)` / `COMMIT(3)` / `INDEX_FULL(4)` |
| 帧开销 | 帧头 `34 B` + tag `16 B` = `REC_OVERHEAD 50 B` |
| Trailer | `48 B`，明文发现提示 + CRC-32，**不是信任根** |
| 密钥槽 | `SLOT_COUNT = 4`，`SLOT_LEN = 112 B`，双表 ping-pong，带 generation 与 MAC |
| AEAD | XChaCha20-Poly1305：key `32 B`、nonce `24 B`、tag `16 B` |
| KDF | Argon2id：salt `16 B`，`m ∈ [8 MiB, 1 GiB]`、`t ≤ 16`、`p ≤ 8` |
| 块 ID | `[u8; 16]` 随机（128 位） |
| 默认切块 / 乱序窗口 | 1 MiB / `shuffle_window = 8`（上限 4096） |

细节（含每条 AAD 字段的设计意图与四路线取舍理由）见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

---

## 版本与成熟度声明

`0.4.0-rc.3.1` 是**个人使用候选版**（release candidate），不是稳定版：

- 里程碑路线：P0 选型与攻击基线 → P1 格式与追加提交 → P2 归档操作 → P3 Windows 桌面 → P4 产品化加固 → P5 / P5-R1 安全与可靠性 → P6 个人交付，另有 MAINT-001（自包含修复）与 MAINT-002（进度与资源表现）两个维护轮次。
- 上述每一轮都保留了**未关闭**的限制条目，没有任何一条因为交付而被「顺手关掉」。
- 我不会声称「生产就绪」「可抵御回滚」「掉电安全」「安全擦除」或「审计通过」——理由见[安全边界与非目标](#安全边界与非目标)。

## License

Apache License 2.0 — 见 [LICENSE](LICENSE)。
 
