<p align="center">
  <img src="./docs/banner.png" alt="WeFlow-macOS" width="100%" />
</p>

<h1 align="center">WeFlow-macOS</h1>

<p align="center">
  <strong>Fully Local WeChat Chat History Extraction, Multi-Format Export &amp; Annual Report Tool for macOS Apple Silicon</strong>
</p>

<p align="center">
  <a href="./README.md">简体中文</a> · <strong>English</strong>
</p>

<p align="center">
  <a href="https://github.com/peryixing-lab/WeFlow-macOS/releases/latest"><img src="https://img.shields.io/github/v/release/peryixing-lab/WeFlow-macOS?style=flat-square&label=Release&color=7C3AED" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/macOS-Apple%20Silicon%20arm64-111111?style=flat-square" alt="macOS Apple Silicon" />
  <img src="https://img.shields.io/badge/Rust-SQLCipher%204%20%C2%B7%20WeChat%204.0--4.2%2B-8B5CF6?style=flat-square" alt="Rust SQLCipher 4 WeChat 4.0-4.2+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-blue.svg?style=flat-square" alt="CC BY-NC-SA 4.0" /></a>
</p>

<p align="center">
  <a href="https://github.com/peryixing-lab/WeFlow-macOS/releases/latest"><strong>Download for macOS</strong></a> ·
  <a href="#what-this-tool-can-do">Core Features</a> ·
  <a href="#installation--usage-3-steps-including-disabling--re-enabling-sip">Install &amp; Usage</a> ·
  <a href="#how-moments-data-is-obtained">Moments Data</a> ·
  <a href="#standalone-cli-mode-optional">CLI Mode</a> ·
  <a href="#building-from-source--local-development-macos-apple-silicon">Build from Source</a> ·
  <a href="#project-structure">Project Structure</a> ·
  <a href="#license--acknowledgments">License</a>
</p>

---

> Upgraded to WeChat 4.0–4.2+ on your Apple Silicon Mac and want to back up years of private chats, group chats, images, and voice messages offline to Markdown / HTML / Excel — or generate an annual and two-person interaction report — only to find that traditional scripts miss older message shards or force you to keep SIP permanently disabled?

Backing up and analyzing modern WeChat chat logs offline on macOS typically runs into several real-world hurdles:

- WeChat 4.1 / 4.2+ uses sharded, encrypted SQLCipher 4 (WCDB) databases, making manual per-database key hunting tedious and prone to missing early historical shards (`message_0.db`, `message_1.db`, ...);
- Many tools require leaving System Integrity Protection (SIP) permanently turned off, or read/write WeChat's original sandbox databases directly, creating security and database corruption risks;
- Encrypted `.dat` images, voice messages, and attachments are scattered across disk, making it hard to preserve a unified timeline and seamless offline viewing after export.

**`WeFlow-macOS (WeFlow-Lite)`** combines a **standalone Rust encryption/decryption engine + desktop workbench** built specifically for Apple Silicon (M-series chips): **100% offline, strictly read-only on original databases** (with automatic WAL snapshot isolation), capturing the WCDB master password on first extraction and **deriving keys for all historical shards in one pass into an encrypted local vault** — after which you can **immediately re-enable full SIP** for long-term browsing, exporting, and annual report generation.

---

## What This Tool Can Do

- **One-Click Database & Image Key Extraction**: Automatically adapts to WeChat 4.0 (Mach VM memory scanning) and WeChat 4.1 / 4.2+ (auto-restarts WeChat and hooks `CommonCrypto` via `lldb` to capture the master password and derive keys for every encrypted database), plus auto-derivation or manual setup for `.dat` image XOR/AES keys.
- **Multi-Format Chat & Media Export**: Batch-exports chats in `txt`, `csv`, `json`, `html`, `markdown`, `xlsx`, and more, while decrypting and organizing images, voice clips, videos, files, and stickers.
- **Multi-Dimensional Annual & Two-Person Reports**: Includes the main Annual Report (with dedicated Media & Sticker Summary and Shares & Footprint Summary pages) and Dual Report, plus 9 new standalone reports: Single-Group Annual, All-Groups Annual, Moments Annual, Media & Stickers, Red Packets & Transfers Ledger, Work-Life Balance, Multi-Year Chronicle, Shares & Footprint, and Circle Comparison.
- **Standalone CLI Engine**: Beyond the desktop app, the built-in Rust engine can run independently in your terminal for key extraction, batch SQLCipher 4 database decryption, and chat exports.

## Upgrading to 1.8.0

This release updates the macOS Apple Silicon build only. Quit the old app and replace it with the new build from this fork while keeping your existing data directory. To verify a downloaded archive, place its matching checksum beside it and run the following command in that folder (use `.zip.sha256` for ZIP downloads).

```bash
shasum -a 256 -c WeFlow-Lite-1.8.0-arm64.dmg.sha256
```

- **9 New Annual Reports** (Single-Group, All-Groups, Moments, Media & Stickers, Ledger, Work-Life Balance, Chronicle, Shares & Footprint, and Circle Comparison), plus two summary pages integrated into the main Annual Report.
- **Moments (`sns.db`) Multi-Table & Shard Support**: Resilient XML parsing, deduplication across shards/tables, and cached date-span guidance on the report cover.
- **Pat Counting & Friend Filtering**: Accurate WeChat 4.x `pat` counting and direction detection; excludes `filehelper` and system/official accounts from friend reports.
- **Received-Only Stickers & Group Nicknames/Avatars**: Expanded local emoticon scanning, `kNonStoreEmoticonTable`/`externmd5`/`aeskey` support, allowlisted Tencent CDN fallback; fixed exact contact lookup prefixes, `chat_room.ext_buffer` group nicknames, and local `head_image.db` avatars.
- After upgrading, click **Regenerate** on previously cached reports to refresh the results.

## System Requirements

- **Hardware & OS**: macOS (Apple Silicon: `M1` / `M2` / `M3` / `M4` and other `arm64` Macs)
- **WeChat Version**: WeChat for macOS 4.0 / 4.1 / 4.2+ (signed in to the target account)
- **System CLI Tools**: Xcode Command Line Tools (provides `/usr/bin/lldb`; if not installed, run `xcode-select --install` in Terminal)

---

## Installation & Usage (3 Steps, Including Disabling & Re-enabling SIP)

> **Important Note**: On macOS, you **only need to enter Recovery Mode once during initial key extraction to temporarily relax SIP debugging restrictions**. Once extraction succeeds, all shard keys and your WeChat WCDB master password are encrypted and stored in your local vault, allowing you to **immediately re-enable full SIP (`csrutil enable`) for everyday use** — with full SIP back on, you can continue browsing, searching, exporting, and generating annual reports, and any new `message_*.db` shards created as new chats accumulate will derive their keys locally without disabling SIP again (unless you switch to a different WeChat account or clear the vault).

### Step 1: Enter Recovery Mode to Temporarily Disable SIP Debugging Restrictions

#### Apple Silicon (M1 / M2 / M3 / M4, etc.)

1. Click the `` menu in the top-left corner → **Shut Down**, and wait until the Mac turns off completely.
2. **Press and hold the power button (Touch ID button)** without releasing until **"Loading startup options"** appears on screen.
3. Click **Options** → **Continue**, select an administrator account, and enter your login password to enter macOS Recovery.
4. From the top menu bar, click **Utilities** → **Terminal**.
5. In the Recovery Terminal, enter either of the commands below and press Return:
   - **Option A (Recommended: disables debugging restrictions only while keeping system file, kernel, and NVRAM protection active)**:
     ```bash
     csrutil enable --without debug
     ```
     > **Note**: Under `csrutil enable --without debug`, macOS still enforces sandbox container privacy protection, so once back on the desktop you **must also grant "Full Disk Access" to `WeFlow-Lite`** (see steps below), or it will not be able to scan your WeChat account.
   - **Option B (Fully disable SIP)**:
     ```bash
     csrutil disable
     ```
6. Enter `y` and your administrator password when prompted; once you see confirmation, click `` in the top-left → **Restart**.
7. Back on your desktop, run the following command in a regular Terminal to verify debugging restrictions are lifted:
   ```bash
   csrutil status
   ```
   (Look for `System Integrity Protection status: disabled.` or `Debugging Restrictions: disabled` in the output.)

> **Intel Mac Reference**: Immediately after powering on, press and hold `Command (⌘) + R` until the Apple logo or spinning globe appears to enter Recovery Mode, then run the same commands under **Utilities → Terminal**.

### Step 2: Install WeFlow-Lite & Extract WeChat Keys in One Click

1. **Ensure command-line debugging tools are installed**:
   ```bash
   xcode-select --install
   ```
2. **Download and install the app**:
   - Download the latest `WeFlow-Lite-*-arm64.dmg` (or `.zip`) from [Releases](https://github.com/peryixing-lab/WeFlow-macOS/releases).
   - Open the `.dmg` and drag `WeFlow-Lite.app` into `/Applications`.
3. **Handle first-launch gatekeeper warning for unnotarized builds (if prompted)**:
   - Because local builds are not notarized with a paid Apple Developer certificate, if macOS says the app "is damaged" or "cannot verify developer", run the command below in Terminal to strip the quarantine attribute:
     ```bash
     xattr -cr /Applications/WeFlow-Lite.app
     ```
   - Or go to **System Settings → Privacy & Security** and click **Open Anyway** at the bottom.
4. **Grant Full Disk Access (Required whenever SIP is not fully disabled)**:
   - Whether **full SIP is enabled (`csrutil enable`)** or **only debugging restrictions are disabled (`csrutil enable --without debug`)**, macOS protects WeChat's sandbox container `~/Library/Containers/com.tencent.xinWeChat/`:
   - Open **System Settings → Privacy & Security → Full Disk Access**, click `+` in the bottom-left, add `/Applications/WeFlow-Lite.app`, and toggle it on (or enable **Data from Other Apps** under **Privacy & Security → Files & Folders → WeFlow-Lite**).
   - You can only skip this step while SIP is completely disabled via `csrutil disable` (though you will still need it once SIP is re-enabled).
5. **Sign in to WeChat**: Open WeChat for macOS and log in to the account you want to export (we recommend turning on **Auto-Login** in WeChat settings beforehand for fully automated restart-and-extract).
6. **Extract all keys in one click**:
   - Launch `WeFlow-Lite`, read and accept the local privacy notice, and select the auto-detected WeChat data directory.
   - Click **Connect WeChat** and enter your Mac login password once in the system authorization prompt.
   - **`WeFlow-Lite` automatically performs a two-stage extraction**:
     - On WeChat 4.0, it directly scans process memory;
     - On WeChat 4.1 / 4.2+, the app **automatically restarts WeChat once**, intercepts `CommonCrypto` via `lldb` during launch/auto-login to capture the WCDB master password, and uses each encrypted database's 16-byte salt header with PBKDF2-HMAC-SHA512 (256,000 iterations) to **derive unique keys for all databases (including every historical message shard) in one shot**, then cleanly detaches (no manual interaction in WeChat or Accessibility permissions required).
   - If WeChat does not have Auto-Login enabled and stops at the QR login screen, scan to confirm as prompted to proceed; to disable auto-restart and trigger extraction manually via search, set `WEFLOW_NO_WECHAT_RESTART=1` before launch (once attached, press `⌘F` in WeChat and search a common character to trigger).
   - After connecting, use the right-hand panel or Settings to auto-fetch the image decryption key (`.dat` XOR/AES) in one click, then click **Enter WeFlow-Lite** to browse and export your full history.

### Step 3: Re-enable Full SIP (Recommended)

Once you confirm your messages, past years, and annual reports load properly, we recommend restoring full system protection:

1. Click `` in the top-left → **Shut Down**, then hold the power button again to enter **Recovery Mode → Utilities → Terminal**.
2. Run the command below, confirm when prompted, and restart your Mac:
   ```bash
   csrutil enable
   ```
3. **Verify container permissions are enabled (Critical)**:
   - Under both **full SIP (`csrutil enable`)** and **`csrutil enable --without debug`**, macOS enforces privacy protection on WeChat's sandbox container (`~/Library/Containers/com.tencent.xinWeChat/`); if you **cannot detect your account** or see permission denied errors after re-enabling SIP:
   - Make sure `/Applications/WeFlow-Lite.app` is added and enabled under **System Settings → Privacy & Security → Full Disk Access** (or toggle on **Data from Other Apps** under **Privacy & Security → Files & Folders → WeFlow-Lite**).
   - Restart `WeFlow-Lite` and you can scan accounts and read chat history normally with full SIP enabled — no need to disable SIP again.

---

## How Moments Data Is Obtained

- **Source (100% Local & Read-Only)**: The Moments report reads WeChat for macOS's local `db_storage/sns/sns.db` and sibling shards/tables (`FeedsV20`, `CommentV20`, `SnsMessage_tmp3`, etc.). The Rust engine derives the decryption key automatically from the WCDB master passphrase already saved in your local vault (including uncheckpointed WAL pages). It is fully offline, read-only, never modifies the original database, and **does not require disabling SIP again**.
- **Why only ~1 month appears by default**: WeChat for macOS only caches recently viewed Moments locally and does not automatically sync your entire historical timeline to disk.
- **Steps to load longer history**:
  1. Open WeChat for macOS and go to **Moments → click your avatar to open My Moments**;
  2. Scroll down continuously until the years or earlier posts you want to analyze have finished loading into local cache (for more complete like/comment interactions, also open the Moments notifications list and scroll down);
  3. Return to `WeFlow-Lite`, open **Moments Annual Report** (or **Annual Report**), and click **Regenerate** in the top-right corner (you can also switch the period to **All Time** to see the full cached date span).
- **Troubleshooting**: If `sns.db` is reported as missing, open Moments once in WeChat for macOS and view a few posts to initialize the database, then click **Regenerate**. If posts appear without like/comment details, the local `sns.db` cache does not yet contain those interaction tables.

---

## Standalone CLI Mode (Optional)

After building locally or extracting `weflow-lite-runtime-release`, you can run the standalone CLI directly in Terminal without launching the desktop UI:

```bash
# 1. Extract all database keys from a running WeChat instance into all_keys.json (requires SIP debug restrictions disabled per Step 1)
sudo ./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release extract-keys --out ./all_keys.json
sudo ./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release extract-keys --method lldb --settle 8 --out ./all_keys.json

# 2. Batch-decrypt all SQLCipher 4 databases into plain SQLite files (including uncheckpointed WAL records)
./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release decrypt-dbs --keys ./all_keys.json --out ./decrypted

# 3. List conversations or export chat history (supports txt, csv, json, html, markdown, xlsx, etc. and --media)
./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release export-chat --keys ./all_keys.json --list
./apps/desktop/resources/runtime/runtime-payload/weflow-lite-runtime-release export-chat --keys ./all_keys.json --name "Contact Name" --formats txt,csv,json --media --out ./exported
```

---

## Building from Source & Local Development (macOS Apple Silicon)

### Prerequisites

- Xcode Command Line Tools (`xcode-select --install`)
- Rust / Cargo toolchain
- Node.js 24 and `pnpm` (generated TypeScript Protobuf contract files are already committed, so re-running `contracts:ts` is normally unnecessary)
- Optional: `ffmpeg` (for select media transcoding features)

### Common Commands

```bash
# From the repository root
cd weflow-macOS
pnpm install --frozen-lockfile

# Run Rust engine unit & integration tests
cargo test --manifest-path engine/Cargo.toml

# Compile and place the native macOS engine binary
npm run engine:build

# Run desktop TypeScript typecheck and unit tests
npm --prefix apps/desktop run typecheck
npm test

# Start desktop dev mode / package dmg and zip
npm run dev
npm run package
```

Build artifacts are output to `apps/desktop/release-lite/` (including `WeFlow-Lite-1.8.0-arm64.dmg`, `WeFlow-Lite-1.8.0-arm64.zip`, and `mac-arm64/WeFlow-Lite.app`).

Emoji graphics are optional local assets; see [Emoji Asset Notice](apps/desktop/src/renderer/public/wxemoji/NOTICE.md) for details.

---

## Project Structure

| Path | Description |
| :--- | :--- |
| [`apps/desktop/`](apps/desktop/) | macOS Apple Silicon desktop client (chat browser, multi-format export, annual/two-person reports, and packaging config) |
| [`engine/src/`](engine/src/) | Standalone Rust runtime engine (`key_extract.rs`, `wcdb.rs`, `vault.rs`, `export.rs`, `media.rs`, `aggregate.rs`, and CLI) |
| [`contracts/`](contracts/) | Shared Protobuf communication contracts and security constraint definitions between desktop UI and Rust engine |
| [`tools/`](tools/) | Build, packaging, and project utility scripts |

---

## License & Acknowledgments

- Upstream project: [hicccc77/WeFlow](https://github.com/hicccc77/WeFlow)
- Released under the **CC BY-NC-SA 4.0** license; see [LICENSE](LICENSE) for details.

<div align="center">

---

**Please use this tool responsibly — solely for backing up and analyzing personal chat records you legitimately own, in compliance with applicable laws and regulations.**

**This software is permanently free and open source; any form of resale or commercial redistribution is strictly prohibited.**

</div>
