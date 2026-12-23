<p align="center">
  <img src="./docs/banner.png" alt="WeFlow-macOS" width="100%" />
</p>

<h1 align="center">WeFlow-macOS</h1>

<p align="center">
  <strong>专为 macOS Apple Silicon 适配的全本地微信聊天记录提取、多格式导出与年度报告工具</strong>
</p>

<p align="center">
  <strong>简体中文</strong> · <a href="./README.en.md">English</a>
</p>

<p align="center">
  <a href="https://github.com/peryixing-lab/WeFlow-macOS/releases/latest"><img src="https://img.shields.io/github/v/release/peryixing-lab/WeFlow-macOS?style=flat-square&label=Release&color=7C3AED" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/macOS-Apple%20Silicon%20arm64-111111?style=flat-square" alt="macOS Apple Silicon" />
  <img src="https://img.shields.io/badge/Rust-SQLCipher%204%20%C2%B7%20WeChat%204.0--4.2%2B-8B5CF6?style=flat-square" alt="Rust SQLCipher 4 WeChat 4.0-4.2+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-blue.svg?style=flat-square" alt="CC BY-NC-SA 4.0" /></a>
</p>

<p align="center">
  <a href="https://github.com/peryixing-lab/WeFlow-macOS/releases/latest"><strong>下载 macOS 版</strong></a> ·
  <a href="#这个工具能帮你搞定什么">核心功能</a> ·
  <a href="#安装与使用三步完成含关闭与恢复-sip-完整指南">安装与使用</a> ·
  <a href="#朋友圈数据如何获取">朋友圈数据获取</a> ·
  <a href="#独立命令行模式可选">CLI 模式</a> ·
  <a href="#从源码构建与本地开发macos-apple-silicon">源码构建</a> ·
  <a href="#项目结构">项目结构</a> ·
  <a href="#开源协议与致谢">开源协议</a>
</p>

---

> 在 Apple Silicon Mac 上升级到微信 4.0–4.2+ 后，想把几年攒下来的私聊、群聊与图片语音完整离线备份成 Markdown / HTML / Excel，或者生成一份年度与双人互动报告——却发现传统脚本只扫得到最近几个月的分片，甚至必须长期裸奔关闭 SIP？

在 macOS 上离线备份与分析新版微信记录时，通常都会遇到这几个现实卡点：

- 微信 4.1 / 4.2+ 采用分片加密的 SQLCipher 4（WCDB）数据库，手工逐库找密钥耗时且极易漏掉早期历史分片（`message_0.db`, `message_1.db`, ...）；
- 许多工具要求长期关闭系统完整性保护（SIP），或者直接读写微信原始沙盒数据库，带来安全与坏库风险；
- 聊天记录里的 `.dat` 加密图片、语音与附件分散存放，导出后难以保持完整时间线与本地离线可查阅体验。

**`WeFlow-macOS（WeFlow-Lite）`** 基于 **Rust 独立加解密引擎 + 桌面工作台** 专为 Apple Silicon（M 系列芯片）适配：**全程离线只读不改原库**（WAL 自动快照隔离），首次提取捕获 WCDB 主密码并**一次性派生全历史分片密钥加密存入本地保险库**，随后即可**立即恢复完整 SIP** 长期日常浏览、导出与生成年度报告。

---

## 这个工具能帮你搞定什么？

- **一键提取数据库与图片密钥**：自动适配 WeChat 4.0（Mach VM 内存扫描）与 WeChat 4.1 / 4.2+（自动重启微信并通过 `lldb` 拦截 `CommonCrypto` 捕获主密码并派生全部加密库密钥），支持自动推导或手动配置 `.dat` 图片 XOR/AES 密钥。
- **多格式聊天与媒体导出**：支持 `txt`、`csv`、`json`、`html`、`markdown`、`xlsx` 等多格式批量导出，支持同步解密并整理图片、语音、视频、文件与表情媒体。
- **多维度年度报告与双人报告**：内置总年度报告（含表情包与多媒体摘要页、分享与兴趣足迹摘要页）与双人专属互动报告，并新增单群年度报告、全群聊年度报告、朋友圈年度报告、表情包与多媒体报告、年度红包与转账账本、工作与生活平衡、多年编年史、分享与兴趣足迹、好友圈对比等 9 类专题报告。
- **独立命令行引擎（CLI）**：除桌面应用外，内置的 Rust 引擎也可在终端独立执行密钥提取、批量解密 SQLCipher 4 数据库与聊天导出。

## 升级到 1.8.0

本版仅更新 macOS Apple Silicon 版本。请退出旧版，用本项目构建的新版替换应用，保留原数据目录。下载后把安装包和同名校验文件放在同一目录，在该目录执行以下命令。下载 ZIP 时请改用对应的 `.zip.sha256` 文件。

```bash
shasum -a 256 -c WeFlow-Lite-1.8.0-arm64.dmg.sha256
```

- **新增 9 类年度专题报告**（单群/全群聊、朋友圈、表情包与多媒体、红包转账账本、工作与生活平衡、多年编年史、分享与兴趣足迹、好友圈对比），并在总年度报告中内置「表情包与多媒体摘要」「分享与兴趣足迹摘要」两页摘要。
- **朋友圈（`sns.db`）多表与分片增强**：兼容多库合并去重、XML 容错与封面时间跨度提示。
- **拍一拍与统计口径修复**：兼容微信 4.x `拍一拍` 计数与方向识别；自动排除「文件传输助手（`filehelper`）」与系统/公众号会话。
- **未发过表情包与群聊昵称/头像修复**：支持更多本地缓存路径、单表情 `aeskey` 解密、`kNonStoreEmoticonTable` 与白名单腾讯 CDN 回退；修复通讯录精确查询前缀，解析 `chat_room.ext_buffer` 群昵称与 `head_image.db` 本地头像。
- 升级后请在已缓存的旧报告右上角点击 **「重新生成」** 以刷新最新结果。

## 系统要求

- **设备与系统**：macOS（Apple Silicon：`M1` / `M2` / `M3` / `M4` 等 `arm64` 机型）
- **微信版本**：电脑版微信 4.0 / 4.1 / 4.2+（已登录目标账号）
- **系统命令行工具**：Xcode Command Line Tools（提供 `/usr/bin/lldb`，未安装时在终端执行 `xcode-select --install`）

---

## 安装与使用（三步完成，含关闭与恢复 SIP 完整指南）

> **重要说明**：在 macOS 上**只需在“首次提取密钥”时进入恢复模式临时关闭一次 SIP 调试限制**。提取成功后，所有分片密钥与微信 WCDB 主密码会加密保存在本机保险库中，**随后即可立即恢复完整 SIP（`csrutil enable`）长期日常使用**——恢复完整 SIP 后不仅照常浏览、搜索、导出和生成年度报告，后续微信随着聊天增长新生成的 `message_*.db` 分片也会在本地自动派生密钥，无需再次关闭 SIP（除非更换新微信号或清空保险库）。

### 步骤一：进入恢复模式临时关闭 SIP 调试限制

#### Apple Silicon（M1 / M2 / M3 / M4 等机型）

1. 点击屏幕左上角 `` 菜单 → **关机**，等待 Mac 完全黑屏关机。
2. **长按电源键（Touch ID 键）不松手**，直到屏幕出现 **“正在载入启动选项”** 后再松开。
3. 点击 **“选项” (Options)** → **继续**，选择管理员账户并输入开机密码进入恢复模式。
4. 在顶部菜单栏点击 **实用工具 (Utilities)** → **终端 (Terminal)**。
5. 在恢复模式终端中输入以下任意一条命令并回车：
   - **方式 A（推荐，仅关闭调试限制，保留系统文件、内核与 NVRAM 保护）**：
     ```bash
     csrutil enable --without debug
     ```
     > **注意**：`csrutil enable --without debug` 下系统仍会开启沙盒容器隐私保护，回到桌面后**同样需要为 `WeFlow-Lite` 打开“完全磁盘访问权限”**（见下方步骤），否则会扫描不到微信账号。
   - **方式 B（完全关闭 SIP）**：
     ```bash
     csrutil disable
     ```
6. 根据提示输入 `y` 并输入管理员密码确认；看到成功提示后点击左上角 `` → **重新启动**。
7. 回到桌面后，可在普通终端运行以下命令确认调试限制已放开：
   ```bash
   csrutil status
   ```
   （输出中出现 `System Integrity Protection status: disabled.` 或 `Debugging Restrictions: disabled` 即表示可用。）

> **Intel 芯片 Mac 参考**：开机后立即持续按住 `Command (⌘) + R` 直至出现苹果图标或旋转地球进入恢复模式，后续在 **实用工具 → 终端** 执行相同命令即可。

### 步骤二：安装 WeFlow-Lite 并一键提取微信密钥

1. **确保已安装命令行调试工具**：
   ```bash
   xcode-select --install
   ```
2. **下载并安装应用**：
   - 前往本仓库 [Releases](https://github.com/peryixing-lab/WeFlow-macOS/releases) 下载最新的 `WeFlow-Lite-*-arm64.dmg`（或 `.zip`）。
   - 打开 `.dmg` 后将 `WeFlow-Lite.app` 拖入 `/Applications`（应用程序）文件夹。
3. **处理未公证应用首次打开拦截（如遇提示）**：
   - 由于本地打包未购买 Apple 开发者公证，若系统提示“已损坏”或“无法验证开发者”，在终端执行以下命令清除隔离属性后即可正常打开：
     ```bash
     xattr -cr /Applications/WeFlow-Lite.app
     ```
   - 或前往 **系统设置 → 隐私与安全性** 底部点击 **仍要打开**。
4. **授予完全磁盘访问权限（未完全关闭 SIP 时必做）**：
   - 无论当前处于**完整开启 SIP（`csrutil enable`）**还是**仅关闭调试限制（`csrutil enable --without debug`）**，macOS 都会保护微信沙盒容器 `~/Library/Containers/com.tencent.xinWeChat/`：
   - 打开 **系统设置 → 隐私与安全性 → 完全磁盘访问权限**，点击左下角 `+` 将 `/Applications/WeFlow-Lite.app` 加入并打开开关（或在 **隐私与安全性 → 文件与文件夹 → WeFlow-Lite** 下开启 **“来自其他 App 的数据”**）。
   - 仅当使用 `csrutil disable` 完全关闭 SIP 时可跳过此步（但恢复 SIP 后仍需开启）。
5. **登录微信**：打开电脑版微信并登录要导出的账号（建议提前在微信设置中开启 **“自动登录”**，体验全自动重启取钥）。
6. **一键提取全部密钥**：
   - 启动 `WeFlow-Lite`，阅读并同意本地隐私说明后，选择自动检测到的微信数据目录。
   - 点击 **“连接微信”**，在弹出的系统授权框中输入一次 Mac 登录密码。
   - **WeFlow-Lite 会自动完成两阶段提取**：
     - 若为 WeChat 4.0，直接扫描进程内存提取；
     - 若为 WeChat 4.1 / 4.2+，软件会**自动重启一次微信**，并在微信启动/自动登录的瞬间通过 `lldb` 拦截 `CommonCrypto` 获取 WCDB 主密码，再利用各加密数据库前 16 字节 salt 通过 PBKDF2-HMAC-SHA512（256,000 次迭代）**一次性派生全部数据库（含全部历史消息分片）的独立密钥**，完成后自动安全分离（全程无需手动操作微信，也无需“辅助功能”权限）。
   - 若微信未开启“自动登录”导致停在扫码页，按提示扫码确认后即可继续；如需关闭自动重启改为手动触发搜索取钥，可在启动前设置环境变量 `WEFLOW_NO_WECHAT_RESTART=1`（挂载后在微信按 `⌘F` 全局搜索常见字触发）。
   - 连接成功后，可在右侧或设置中一键自动获取聊天图片解密密钥（`.dat` XOR/AES），随后点击 **“进入 WeFlow-Lite”** 即可浏览与导出全部历史记录。

### 步骤三：重新开启完整 SIP（推荐）

确认消息记录、历史年份及年度报告均可正常加载后，建议恢复系统完整保护：

1. 点击左上角 `` → **关机**，再次按住电源键进入 **恢复模式 → 实用工具 → 终端**。
2. 执行以下命令并按提示确认，然后重启电脑：
   ```bash
   csrutil enable
   ```
3. **确认容器权限已开启（关键）**：
   - 在**完整开启 SIP（`csrutil enable`）**与 **`csrutil enable --without debug`** 下，macOS 都会对微信沙盒容器（`~/Library/Containers/com.tencent.xinWeChat/`）启用隐私保护；若重新开启 SIP 后遇到**无法扫描到账号**或提示权限被拒：
   - 请确保已在 **系统设置 → 隐私与安全性 → 完全磁盘访问权限** 中添加 `/Applications/WeFlow-Lite.app` 并打开开关（或在 **隐私与安全性 → 文件与文件夹 → WeFlow-Lite** 下开启 **“来自其他 App 的数据”**）。
   - 重启 `WeFlow-Lite` 后即可在开启完整 SIP 的状态下正常扫描账号与读取聊天记录，无需再关闭 SIP。

---

## 朋友圈数据如何获取

- **数据来源（纯本地只读）**：朋友圈年度报告读取 Mac 微信本地 `db_storage/sns/sns.db` 及同目录分片/临时表（兼容 `FeedsV20`、`CommentV20`、`SnsMessage_tmp3` 等），引擎会使用本地保险库已保存的 WCDB 主密码自动派生密钥（含 WAL 未刷盘数据）。全程离线只读、不联网抓取、不修改原库，**无需重新关闭 SIP**。
- **为什么默认只能看到最近约 1 个月？**：Mac 版微信默认只缓存近期刷到或浏览过的朋友圈动态，不会主动把全部历史动态同步到本地数据库。
- **获取更长历史数据的步骤**：
  1. 打开 Mac 版微信，进入 **「朋友圈」→ 点击个人头像进入「我的朋友圈」**；
  2. 持续向下滚动页面，把希望纳入统计的年份或更早动态加载到本地缓存（如需更完整的点赞/评论互动，可同时打开朋友圈消息通知列表向下浏览）；
  3. 回到 `WeFlow-Lite`，打开 **「朋友圈年度报告」**（或 **「总年度报告」**），点击右上角 **「重新生成」**（也可切换时间段为 **「全部时间」** 查看本地缓存覆盖的完整起止日期）。
- **常见问题**：若提示未检测到 `sns.db`，先在 Mac 微信打开一次朋友圈并浏览几条动态以触发建库，再点击「重新生成」；若只看到发圈统计而没有点赞/评论明细，说明当前本地 `sns.db` 尚未缓存对应的互动通知表。

---

## 独立命令行模式（可选）

本地构建或解包出 `weflow-lite-runtime-release` 后，可直接在终端使用独立 CLI（无需启动桌面界面）：

```bash
# 1. 从运行中的微信提取全部数据库密钥并写入 all_keys.json（需先按步骤一放开 SIP 调试限制）
sudo ./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release extract-keys --out ./all_keys.json
sudo ./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release extract-keys --method lldb --settle 8 --out ./all_keys.json

# 2. 批量解密全部 SQLCipher 4 数据库为明文 SQLite（含 WAL 未刷盘记录）
./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release decrypt-dbs --keys ./all_keys.json --out ./decrypted

# 3. 列出会话或导出聊天记录（支持 txt, csv, json, html, markdown, xlsx 等与 --media）
./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release export-chat --keys ./all_keys.json --list
./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release export-chat --keys ./all_keys.json --name "联系人昵称" --formats txt,csv,json --media --out ./exported
```

---

## 从源码构建与本地开发（macOS Apple Silicon）

### 环境要求

- Xcode Command Line Tools（`xcode-select --install`）
- Rust / Cargo 工具链
- Node.js 24 与 `pnpm`（仓库已包含生成好的 TypeScript Protobuf 契约文件，一般无需重跑 `contracts:ts`）
- 可选：`ffmpeg`（用于部分多媒体转码能力）

### 常用命令

```bash
# 从仓库根目录进入 macOS 工程
cd weflow-macOS
pnpm install --frozen-lockfile

# 运行 Rust 引擎单元测试与集成测试
cargo test --manifest-path engine/Cargo.toml

# 编译并放置 macOS 原生引擎二进制
npm run engine:build

# 运行桌面端 TypeScript 类型检查与单元测试
npm --prefix apps/desktop run typecheck
npm test

# 启动桌面端开发模式 / 打包 dmg 与 zip
npm run dev
npm run package
```

打包产物位于 `apps/desktop/release-lite/`（包含 `WeFlow-Lite-1.8.0-arm64.dmg`、`WeFlow-Lite-1.8.0-arm64.zip` 与 `mac-arm64/WeFlow-Lite.app`）。

表情图像为可选本地资源，详情参见 [表情资源说明](apps/desktop/src/renderer/public/wxemoji/NOTICE.md)。

---

## 项目结构

| 路径 | 说明 |
| :--- | :--- |
| [`apps/desktop/`](apps/desktop/) | macOS Apple Silicon 桌面客户端（会话浏览、多格式导出、年度/双人报告与打包配置） |
| [`engine/src/`](engine/src/) | Rust 独立运行时引擎（`key_extract.rs`、`wcdb.rs`、`vault.rs`、`export.rs`、`media.rs`、`aggregate.rs` 与 CLI） |
| [`contracts/`](contracts/) | 桌面端与 Rust 引擎共享的 Protobuf 通信契约与安全约束定义 |
| [`tools/`](tools/) | 构建、打包与工程辅助脚本 |

---

## 开源协议与致谢

- 上游项目：[hicccc77/WeFlow](https://github.com/hicccc77/WeFlow)
- 本项目基于 **CC BY-NC-SA 4.0** 协议发布，详情见 [LICENSE](LICENSE)。

<div align="center">

---

**请负责任地使用本工具，仅用于备份与分析个人合法拥有的聊天记录，并遵守相关法律法规。**

**本软件永久免费、开源，严禁任何形式的倒卖或二次售卖。**

</div>
