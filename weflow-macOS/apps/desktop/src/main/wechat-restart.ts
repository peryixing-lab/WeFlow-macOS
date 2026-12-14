/**
 * macOS automatic key capture restarts WeChat under the debugger so the WCDB
 * passphrase derivation happens while the lldb breakpoints are armed. That needs
 * no Accessibility or Automation permission, only the macOS administrator
 * password the debugger already asks for. Users can opt out with
 * WEFLOW_NO_WECHAT_RESTART=1 and fall back to the manual search flow.
 */
export function shouldRestartWeChatForCapture(platform: NodeJS.Platform, env: NodeJS.ProcessEnv): boolean {
  return platform === 'darwin' && env.WEFLOW_NO_WECHAT_RESTART !== '1'
}

export type WeChatRestartDialogOptions = {
  type: 'question'
  buttons: string[]
  defaultId: number
  cancelId: number
  message: string
  detail: string
}

export function wechatRestartDialogOptions(): WeChatRestartDialogOptions {
  return {
    type: 'question',
    buttons: ['重启微信并自动提取', '取消'],
    defaultId: 0,
    cancelId: 1,
    message: '自动提取密钥需要重启一次微信',
    detail: 'WeFlow-Lite 会退出并重新打开微信，在启动/自动登录的瞬间捕获密钥，全程不需要你手动操作微信，也不需要授予“辅助功能”权限。'
      + '如果微信关闭了“自动登录”，重启后需要你在微信中手动登录一次；若正在通话或有未发送内容，请先处理后再继续。'
  }
}
