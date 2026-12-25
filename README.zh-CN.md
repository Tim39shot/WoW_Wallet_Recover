# WoW_Wallet_Recover

**[English](README.md)** | **[简体中文](README.zh-CN.md)**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Dependencies](https://img.shields.io/badge/依赖-无-success)
![Network](https://img.shields.io/badge/联网-无(离线)-informational)
![License](https://img.shields.io/badge/license-MIT-green)

一款离线、零依赖、源码可审计的**浏览器插件钱包**找回工具。当你同时忘记了插件的解锁密码和助记词时，它能帮你重新拿回**自己的**钱包——加密保险库仍然保存在浏览器配置文件里，本工具在你的本机上，用**你提供的候选密码列表**逐一尝试解密。

> **它是"密码列表逐一尝试"，不是无限暴力破解。** 正确密码不在你的候选列表里，就无法找回——本工具在设计上不具备无限制暴力破解能力。

---

## 支持的钱包与浏览器

| 钱包 | 存储格式 | 置信度 |
|---|---|---|
| MetaMask、Ronin、TokenPocket、Binance Chain Wallet（旧版） | `browser-passworder`（AES-256-GCM，KDF 由 `keyMetadata` 声明） | 已验证 |
| Phantom | 双层 NaCl SecretBox（XSalsa20-Poly1305）+ base58 | 已验证 |
| Trust Wallet（新版） | V3 keystore：scrypt/PBKDF2 + AES-128-CTR + keccak-mac（unlock-key 预派生） | 已验证 |
| OKX、Bitget（BitKeep）、Binance Wallet、Coinbase Wallet | ethers 系 V3 keystore（scrypt + AES-128-CTR + keccak-mac） | 已对照官方扩展源码核实 |
| Trust 旧版 `trust:vault`、Solflare（旧版 CTR + 新版 walletdata/Argon2id）、CryptoJS-Salted（`U2FsdGVkX1…`）记录 | 多种 | 尽力而为 |

**浏览器：** Chrome、Edge、Brave、Chromium、Vivaldi、Opera（Local/Sync Extension Settings 的 LevelDB + IndexedDB + localStorage），以及 Firefox（`browser-extension-data/storage.js`，基础支持）。

## 工作原理

1. **定位**本地浏览器插件存储中的加密保险库记录（纯 Python 实现的 LevelDB 日志/SSTable 读取器——含 Snappy 解压——外加 IndexedDB 与 localStorage 扫描）。
2. **提取**每个钱包各自的保险库格式（逐钱包定制的提取器，对照公开样本与官方扩展源码核实）。
3. **逐一尝试你的候选密码**：派生密钥（PBKDF2 / scrypt / EVP_BytesToKey / …）→ 解密 → 校验。
4. **如实校验**：GCM / SecretBox / keccak-mac 命中属于*密码学级确认*；无认证标签的格式（CBC/CTR）只做结构校验，输出中始终如实标注。
5. **写出结果**到 `./recovered_vaults/`（权限 0600）。助记词与私钥永远不会打印到终端——只出现在结果文件里。

支持联动派生：当某条记录（如 Ronin 的内部 passcode 记录）解出的是保护另一个保险库的密钥时，该密钥会自动对未解开的记录复试。

## 环境要求

- **Python 3.8 或更高版本。** 检查是否已安装：
  - macOS / Linux：`python3 --version`
  - Windows：`py --version`（或 `python --version`）
- 如果没装或版本过低：到 [python.org](https://www.python.org/downloads/) 下载安装。Windows 安装时**务必勾选 "Add python.exe to PATH"**。
- 不需要其他任何第三方包——两个库只是*可选加速项*（`cryptography` 加速 AES-GCM，`argon2-cffi` 用于 Solflare 的 Argon2id 信封），不装也能完整运行。
- **扫描前先关闭浏览器**——正在运行的浏览器会不断重写存储文件，可能导致结果不完整。最安全的做法是在断网机器上运行，或对**复制出来的**浏览器配置文件进行分析。

## 使用步骤（新手友好）

### 文件放在哪里——先看这一节

两个文件都是普通文件，放在**同一个文件夹**里即可：

| 文件 | 位置 | 说明 |
|---|---|---|
| `WoW_Wallet_Recover.py` | 你的工作文件夹 | 工具本体（从本仓库下载） |
| `candidates.txt` | **同一个文件夹**（名字可以随意） | 你的密码候选列表，每行一个 |

> 工具**绝不会移动或修改**这两个文件。它会在**你运行命令时所在的文件夹**里创建 `recovered_vaults/` 结果文件夹——所以一定要先 `cd` 进入工作文件夹再运行，结果就会出现在脚本旁边。

典型目录结构：

```text
macOS / Linux:  ~/Desktop/wow-recover/
                ├── WoW_Wallet_Recover.py
                ├── candidates.txt
                └── recovered_vaults/        (运行时由工具自动创建)

Windows:        C:\Users\<你>\Desktop\wow-recover\
                (结构与上面完全相同)
```

### 第 1 步 — 准备密码列表

新建 `candidates.txt`，**纯文本**、**每行一个候选密码**、保存为 **UTF-8** 编码：

- **macOS：** 用"文本编辑"打开，先点菜单 *格式 → 制作纯文本*，再输入，最后另存为工作文件夹里的 `candidates.txt`。
- **Windows：** 用"记事本"，*文件 → 另存为*，文件名 `candidates.txt`，编码选 **UTF-8**，保存到工作文件夹。
- 把你在这钱包上用过的密码都写进去：旧密码、密码+年份、密码+`!`、手机号、宠物名、你复用过的旧邮箱密码……包括打错字的版本和大小写变体。通常 10～50 个好候选就够了。
- 也可以不用文件，直接在命令行里用 `--password "猜测1" --password "猜测2"`（可重复），或粘进 `WoW_Wallet_Recover.py` 顶部的 `PASSWORDS_MANUAL` 列表。

### 第 2 步 — macOS / Linux 运行

1. 打开**终端**（macOS：应用程序 → 实用工具 → 终端，或用聚焦搜索"终端"）。
2. 进入工作文件夹：

   ```bash
   cd ~/Desktop/wow-recover
   ```

3. 运行工具：

   ```bash
   python3 WoW_Wallet_Recover.py --passwords candidates.txt
   ```

就这么简单。首次运行会先做密码学自检（几秒钟），然后扫描浏览器数据，再逐一尝试你的密码。

### 第 3 步 — Windows 运行

1. 还没装 Python 的话：到 [python.org](https://www.python.org/downloads/) 安装，**勾选 "Add python.exe to PATH"**。装完后关掉并重新打开终端窗口。
2. 打开 **PowerShell**：按 `Win` 键，输入 `powershell` 回车。（或在资源管理器中打开工作文件夹，点一下地址栏，输入 `powershell` 回车——会直接在该文件夹里打开。）
3. 进入工作文件夹：

   ```powershell
   cd C:\Users\<你>\Desktop\wow-recover
   ```

4. 运行工具（注意：Windows 下命令是 `py` 或 `python`，**不是** `python3`）：

   ```powershell
   py WoW_Wallet_Recover.py --passwords candidates.txt
   ```

   - 如果提示 `py` 不是有效命令，改用 `python WoW_Wallet_Recover.py --passwords candidates.txt`。
   - 如果输入 `python` 弹出了微软商店：改用 `py`（或在 设置 → 应用 → 高级应用设置 → 应用执行别名 里关掉那个别名）。
5. 如果杀毒软件对脚本报警：它就是一个可读的普通 Python 文件——可以直接打开查看，或断网运行一次（它本来就不联网）。

### 第 4 步 — 看懂输出

- `[OK] HIT!` = 有密码解开了。完整明文（助记词 / 私钥 / 保险库 JSON）在 `recovered_vaults/recovered_NN_<钱包名>.txt`，文件末尾有 **Key materials** 关键材料块。终端本身永远不显示助记词。
- `[..] no hit` = 该记录没解开；它的（仍处于加密状态的）记录已导出到 `recovered_vaults/vault_NN_*.json`，供后续分析。
- `--find-only` 模式下的 `exported` 行 = 已定位到保险库；去掉 `--find-only` 重新运行即可真正尝试密码。

### 常用变化

```bash
# 只处理某个钱包（名字包含即可，如 MetaMask / Phantom / Trust）
python3 WoW_Wallet_Recover.py --passwords candidates.txt --wallet MetaMask

# 不用文件，直接给单个猜测
python3 WoW_Wallet_Recover.py --password "MyOldPassword2019" --password "pw2020!"

# 只定位并导出保险库，不跑密码
python3 WoW_Wallet_Recover.py --find-only

# 导出原始存储记录（用于请求格式支持）
python3 WoW_Wallet_Recover.py --dump

# 对"密码确定正确但常规方案解不开"的保险库搜索方案空间
# （编码 × KDF × 密码器变体）
python3 WoW_Wallet_Recover.py --probe

# 分析单个文件 / 位于非默认位置的浏览器配置目录
python3 WoW_Wallet_Recover.py --file 路径\000003.log
python3 WoW_Wallet_Recover.py --path "C:\Users\<你>\AppData\Local\Google\Chrome\User Data"
```

以上命令在 Windows 上请把 `python3` 换成 `py`（或 `python`）；macOS/Linux 用 `python3`。

## 全部命令行选项

| 选项 | 含义 |
|---|---|
| `--passwords FILE` | 密码候选文件（UTF-8，每行一个） |
| `--password VALUE` | 单个候选密码，可重复 |
| `--wallet NAME` | 只处理名字包含 NAME 的钱包 |
| `--find-only` | 只定位并导出保险库，不尝试密码 |
| `--dump` | 把原始存储记录导出为 JSON（用于请求格式支持） |
| `--file PATH` | 分析单个文件（`.log/.ldb/.sst` 自动走解析器） |
| `--path DIR` | 浏览器 User Data 目录在非默认位置时手动指定 |
| `--jobs N` | 并行进程数（默认 = CPU 核数） |
| `--deep` | 追加 scrypt 等慢速方案 |
| `--thorough` | 字段编码有歧义时多试组合 |
| `--probe` | 对未解开的保险库搜索方案空间（≤200 个密码） |

## 找回成功后——立即行动

一旦工具找回你的解锁密码、助记词或私钥：

1. **立即登录钱包**，确认资产。
2. **把全部资产转移到安全钱包**——最好是全新生成的（理想情况是硬件钱包）钱包，助记词离线保存。要把找回的凭据视为*已泄露*：密码已在明文文件里流转过，保险库本身也可能早已暴露。
3. 用完**删除工作文件**：`recovered_vaults/`、候选密码列表、以及本次会话的终端历史。

## 安全与隐私

- **源码可审计**——整个工具就是一个可读的 Python 单文件（约 4700 行，无混淆、无构建步骤）。启动时运行完整的自检，用官方测试向量（AES、GCM、CBC、Salsa20、Poly1305/SecretBox、base58、BIP39、Keccak-256）加端到端合成保险库样本验证每一个密码学原语。
- **不用第三方依赖**——仅使用 Python 3.8+ 标准库（可选加速项见"环境要求"）。
- **完全离线**——没有任何网络代码。你可以亲自核实：全部 import 为 `argparse, base64, hashlib, json, os, re, struct, sys, time, zlib, concurrent.futures`（加上两个可选包）。唯一调用过的外部进程是本机 CPU 信息查询（`sysctl` / `reg query` / `/proc/cpuinfo`），用于在同一台机器上重建 OKX 的设备指纹。
- **浏览器数据只读**——绝不修改浏览器配置文件里的任何内容，输出只写入 `./recovered_vaults/`。
- **无遥测**——没有分析、没有崩溃上报、没有回传。永远没有。

## 兼容性与更新

本工具的原理是解析**特定版本钱包插件的磁盘存储格式**。钱包厂商和浏览器厂商更新频繁，一次更新就可能改变存储键名、加密信封格式、KDF 参数或记录的序列化方式——**浏览器或钱包插件更新后，本工具可能也需要同步更新才能继续有效**；新发布的钱包版本则可能尚未支持。

如果某个以前能识别的钱包突然找不到了：请用 `--dump` 导出记录，并携带导出文件提交 GitHub Issue。让解析器与插件版本保持同步是本工具维护工作的一部分——请始终使用本仓库的最新版本。

## 如实的局限说明

- 正确密码不在你的候选列表里就无法找回——本工具不做无限制暴力破解。
- 带认证的格式（GCM / SecretBox / keccak-mac）给出密码学级的命中确认；无认证格式（CBC / CTR）依赖结构校验（合法填充 + JSON 结构 + 钱包关键词），这是强启发式——输出中始终告诉你命中的是哪一种。
- 部分格式（Solflare 旧版、Argon2id 信封、CryptoJS-Salted 记录）按"尽力而为"处理；`--dump` 可导出原始记录以便请求定制解密支持。

## 功能赞助

有些找回场景需要本工具**尚未支持**的钱包、存储布局或 KDF 变体。你可以赞助开发某个具体功能：

- **标准价格：每个功能 500 美元，预先支付。**
- 典型范围：新增一个钱包插件、一种新的保险库/KDF 格式、或一种新的浏览器存储布局。
- 流程：请先联系沟通——通常会先用 `--dump` 导出**核实格式后再付款**，不会让你为无法实现的需求付费。
- 交付方式：功能会进入本开源工具，社区同样受益。

请通过 [Telegram](https://t.me/Kate_lua) 沟通你的情况。

## 联系方式

- **Telegram： @Kate_lua**
- **GitHub Issues：** 欢迎在此提交 bug 报告、格式支持请求（附上 `--dump` 导出）与功能讨论。

## 法律声明

本工具**仅限用于在你自己的电脑上找回属于你自己的钱包**。对你不拥有的钱包、或未获得持有人明确授权的钱包使用本工具，在绝大多数司法辖区均属违法（非法侵入计算机系统、盗窃）。使用本软件即表示你确认你是被处理钱包的合法持有人，并自行承担遵守所在地区法律的全部责任。

作者不对任何资金或数据损失承担责任。加密资产找回没有后悔药：转移大额资产前，**务必**先用小额测试交易验证找回的内容。

## 许可证

[MIT](LICENSE)
