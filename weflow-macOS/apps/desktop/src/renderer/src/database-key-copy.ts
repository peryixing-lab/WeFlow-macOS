// Automatic database-key copy and budget on Windows, reading the key
// from the WeChat instance that is already logged in.

export type AutoDatabaseKeyCopy = {
  /** Subtitle under the onboarding step title. */
  intro: string
  /** Ordered steps shown before the user starts; absent when one line is enough. */
  steps?: readonly string[]
  /** Progress text while the onboarding connection runs. */
  busy: string
  /** Hint under the settings group title. */
  hint: string
  /** Row description while a settings acquisition runs. */
  settingsBusy: string
}

/** macOS waits through the administrator prompt and the user's login. */
export const MAC_DATABASE_KEY_WAIT_SECONDS = 300

export function isMacDatabaseKeyFlow(platform: string | undefined): boolean {
  return platform === 'darwin'
}

/** Seconds the desktop asks the engine to wait for one automatic acquisition. */
export function databaseKeyAcquisitionSeconds(platform: string | undefined, otherPlatformSeconds: number): number {
  return isMacDatabaseKeyFlow(platform) ? MAC_DATABASE_KEY_WAIT_SECONDS : otherPlatformSeconds
}

const MAC_STEPS = [
  '开启 SIP 时请先在“系统设置 → 隐私与安全性 → 完全磁盘访问权限”中添加并开启 WeFlow-Lite（否则无法扫描微信数据目录）；首次提取密钥需在恢复模式临时关闭 SIP 调试限制（推荐 csrutil enable --without debug，或 csrutil disable），保存密钥后即可执行 csrutil enable 恢复完整 SIP 日常使用。',
  '保持电脑版微信处于登录状态（若停在登录界面，也可在授权后扫码登录）。',
  '选择数据目录后点击“连接微信”，在系统授权框中输入 Mac 登录密码。',
  'WeFlow-Lite 会自动退出并重新打开微信，在启动/自动登录的瞬间抓取密钥；全程无需操作微信，也不需要使用“辅助功能”权限。',
] as const

const WINDOWS_COPY: AutoDatabaseKeyCopy = {
  intro: '保持电脑版微信登录，选择要连接的账号。',
  busy: '正在连接微信，请保持微信登录…',
  hint: '保持电脑版微信登录，再点“自动获取”。获取后密钥由本机加密保存，只用于读取当前账号的数据。',
  settingsBusy: '正在获取并验证，可能需要几分钟，请保持微信登录。',
}

const MAC_COPY: AutoDatabaseKeyCopy = {
  intro: '首次连接需临时关闭 SIP 调试限制并登录微信；密钥保存后可恢复完整 SIP 日常使用。',
  steps: MAC_STEPS,
  busy: '正在准备系统授权，随后会自动重启微信并抓取密钥，请勿操作微信…',
  hint: '首次取钥请在已临时关闭 SIP 调试限制（csrutil enable --without debug 或 csrutil disable）且微信已登录的状态下点击“自动获取”，输入一次 Mac 登录密码；WeFlow-Lite 会自动重启微信并在启动瞬间提取全部数据库密钥与主密码（保存后即可恢复完整 SIP，后续新增分片也会自动派生解密），无需手动操作微信，也不需要“辅助功能”权限。自定义关闭自动重启可设置 WEFLOW_NO_WECHAT_RESTART=1。',
  settingsBusy: '等待系统授权；WeFlow-Lite 会自动重启微信并提取数据库密钥，无需手动操作微信。',
}

export function autoDatabaseKeyCopy(platform: string | undefined): AutoDatabaseKeyCopy {
  return isMacDatabaseKeyFlow(platform) ? MAC_COPY : WINDOWS_COPY
}

/**
 * Text for one progress step reported by the engine. Keys are stable; an
 * unknown key falls back to a neutral line rather than showing raw text.
 */
export function databaseKeyProgressText(messageKey: string, platform: string | undefined): string {
  const mac = isMacDatabaseKeyFlow(platform)
  const shardMatch = /^key\.progress\.lldb_capturing_shards:(\d+):(\d+)$/.exec(messageKey)
  if (shardMatch) {
    const matched = Number(shardMatch[1])
    const total = Number(shardMatch[2])
    if (total > 0 && matched >= total) {
      return `已集齐全部 ${total}/${total} 个聊天记录分片库，稍候几秒将自动完成并安全分离…`
    }
    return `已捕获 ${matched}/${total} 个聊天记录分片库：正在根据主密码派生其余分片密钥…`
  }
  switch (messageKey) {
    case 'key.progress.discovering': return '正在查找微信进程…'
    case 'key.progress.scanning': return '正在扫描微信内存并验证密钥…'
    case 'key.progress.admin_authorization': return '等待系统授权：请在弹出的密码框中输入 Mac 登录密码…'
    case 'key.progress.restarting_wechat': return '正在重启微信，以便在启动/自动登录瞬间捕获密钥（约 10 秒，无需操作微信）…'
    case 'key.progress.lldb_attaching': return '正在挂载微信进程以捕获数据库密钥…'
    case 'key.progress.lldb_capturing': return '已挂载微信：正在捕获数据库密钥（此时微信可能略慢）…'
    case 'key.progress.lldb_capturing_passive': return '正在用捕获到的主密码派生全部数据库密钥，微信即将恢复…'
    case 'key.progress.lldb_capturing_partial': return '正在补扫缺失的数据库密钥，稍候几秒自动完成…'
    case 'key.progress.waiting_for_login': return mac ? '等待微信登录：请在电脑版微信中登录该账号，并在手机上确认。' : '正在等待微信数据…'
    case 'key.progress.verifying': return '正在验证密钥…'
    case 'key.progress.sealing': return '正在保存密钥…'
    case 'key.progress.completed': return '密钥已获取。'
    default: return '正在获取数据库密钥…'
  }
}
