<p align="center">
  <img src="./weflow-macOS/docs/banner.png" alt="WeFlow-macOS" width="100%" />
</p>

<h1 align="center">WeFlow-macOS</h1>

<p align="center">
  <strong>专为 macOS Apple Silicon 适配的全本地微信聊天记录提取、多格式导出与年度报告工具</strong>
</p>

<p align="center">
  <a href="./weflow-macOS/README.md"><strong>简体中文完整文档</strong></a> · <a href="./weflow-macOS/README.en.md">English Documentation</a>
</p>

<p align="center">
  <a href="https://github.com/peryixing-lab/WeFlow-macOS/releases/latest"><img src="https://img.shields.io/github/v/release/peryixing-lab/WeFlow-macOS?style=flat-square&label=Release&color=7C3AED" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/macOS-Apple%20Silicon%20arm64-111111?style=flat-square" alt="macOS Apple Silicon" />
  <img src="https://img.shields.io/badge/Rust-SQLCipher%204%20%C2%B7%20WeChat%204.0--4.2%2B-8B5CF6?style=flat-square" alt="Rust SQLCipher 4 WeChat 4.0-4.2+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-blue.svg?style=flat-square" alt="CC BY-NC-SA 4.0" /></a>
</p>

<p align="center">
  <a href="https://github.com/peryixing-lab/WeFlow-macOS/releases/latest"><strong>下载 macOS 版</strong></a> ·
  <a href="./weflow-macOS/README.md#安装与使用三步完成含关闭与恢复-sip-完整指南">安装与使用（含 SIP 指南）</a> ·
  <a href="./weflow-macOS/README.md#朋友圈数据如何获取">朋友圈数据获取</a> ·
  <a href="./weflow-macOS/README.md#独立命令行模式可选">CLI 模式</a> ·
  <a href="./weflow-macOS/README.md#从源码构建与本地开发macos-apple-silicon">源码构建</a>
</p>

---

> **项目源码位于 [`weflow-macOS/`](./weflow-macOS/) 目录。** 本仓库仅维护 macOS Apple Silicon 版本，开发和打包前请先执行 `cd weflow-macOS`。详细安装步骤、SIP 关闭与恢复指南、朋友圈数据说明与 CLI 用法请查阅 [完整中文文档](./weflow-macOS/README.md) 或 [English README](./weflow-macOS/README.en.md)。

## 核心特性

- **全本地只读与一键提取密钥**：基于 Rust 独立加解密引擎适配 WeChat 4.0 / 4.1 / 4.2+，采用 WAL 快照隔离、不修改微信原始数据库；首次提取派生全历史分片密钥并加密存入本地保险库后，即可**立即恢复完整 SIP** 长期日常使用。
- **多格式聊天与媒体导出**：支持 `txt`、`csv`、`json`、`html`、`markdown`、`xlsx` 等多格式批量导出，并同步解密整理图片、语音、视频、文件与表情媒体。
- **多维度年度报告与双人报告**：内置总年度报告、双人互动报告，以及单群/全群聊、朋友圈、表情包与多媒体、年度红包与转账账本、工作与生活平衡、多年编年史、分享与兴趣足迹、好友圈对比等 9 类年度专题报告。
- **独立命令行引擎（CLI）**：内置 Rust 引擎支持在终端独立执行密钥提取、批量解密 SQLCipher 4 数据库与聊天导出。

## 下载与安装

请前往 [Releases](https://github.com/peryixing-lab/WeFlow-macOS/releases) 下载适用于 **macOS Apple Silicon（arm64）** 的 `WeFlow-Lite-<version>-arm64.dmg` 或 `WeFlow-Lite-<version>-arm64.zip`（附同名 `.sha256` 校验文件）。

完整安装、授权与升级说明见 [weflow-macOS/README.md](./weflow-macOS/README.md#安装与使用三步完成含关闭与恢复-sip-完整指南)。

## 本地开发与构建

需安装 Xcode Command Line Tools、Rust / Cargo、Node.js 24 与 `pnpm`：

```bash
cd weflow-macOS
pnpm install --frozen-lockfile
npm run engine:build
npm run dev
```

更多测试与打包命令见 [源码构建与本地开发](./weflow-macOS/README.md#从源码构建与本地开发macos-apple-silicon)。

## 仓库结构

| 路径 | 说明 |
| :--- | :--- |
| [`weflow-macOS/`](./weflow-macOS/) | macOS Apple Silicon 完整源码（桌面端、Rust 独立引擎、Protobuf 契约、构建脚本与中英文文档） |
| [`.github/workflows/release.yml`](./.github/workflows/release.yml) | macOS Apple Silicon 自动构建、测试与发布工作流 |
| [`LICENSE`](./LICENSE) | 开源协议（CC BY-NC-SA 4.0） |

## 开源协议与致谢

- 上游项目：[hicccc77/WeFlow](https://github.com/hicccc77/WeFlow)
- 本项目基于 **CC BY-NC-SA 4.0** 协议发布，详情见 [LICENSE](./LICENSE)。

<div align="center">

---

**请负责任地使用本工具，仅用于备份与分析个人合法拥有的聊天记录，并遵守相关法律法规。**

**本软件永久免费、开源，严禁任何形式的倒卖或二次售卖。**

</div>
