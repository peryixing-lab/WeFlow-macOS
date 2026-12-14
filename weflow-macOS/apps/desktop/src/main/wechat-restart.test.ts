import assert from 'node:assert/strict'
import { test } from 'node:test'
import { shouldRestartWeChatForCapture, wechatRestartDialogOptions } from './wechat-restart.ts'

test('automatic capture restart is macOS-only and can be disabled', () => {
  assert.equal(shouldRestartWeChatForCapture('darwin', {}), true)
  assert.equal(shouldRestartWeChatForCapture('darwin', { WEFLOW_NO_WECHAT_RESTART: '1' }), false)
  assert.equal(shouldRestartWeChatForCapture('win32', {}), false)
})

test('the consent dialog explains the restart and offers a cancel path', () => {
  const options = wechatRestartDialogOptions()
  assert.equal(options.type, 'question')
  assert.equal(options.cancelId, 1)
  assert.deepEqual(options.buttons, ['重启微信并自动提取', '取消'])
  assert.match(options.message, /重启/)
  assert.match(options.detail, /自动登录/)
  assert.match(options.detail, /辅助功能/)
})
