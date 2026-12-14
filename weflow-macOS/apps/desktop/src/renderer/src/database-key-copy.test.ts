import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { autoDatabaseKeyCopy, databaseKeyAcquisitionSeconds, isMacDatabaseKeyFlow, MAC_DATABASE_KEY_WAIT_SECONDS } from './database-key-copy.ts'

describe('database key copy by platform', () => {
  it('keeps the Windows flow reading the already logged-in WeChat', () => {
    const copy = autoDatabaseKeyCopy('win32')
    assert.equal(copy.steps, undefined)
    assert.match(copy.hint, /保持电脑版微信登录/)
    assert.match(copy.busy, /保持微信登录/)
    assert.equal(isMacDatabaseKeyFlow('win32'), false)
  })

  it('guides macOS users through one-time SIP debug relaxation without broken codesign instructions', () => {
    const copy = autoDatabaseKeyCopy('darwin')
    assert.ok(copy.steps && copy.steps.length === 4)
    assert.match(copy.steps[0], /SIP/)
    assert.match(copy.steps[1], /登录/)
    assert.match(copy.steps[2], /点击“连接微信”/)
    assert.match(copy.steps[2], /Mac 登录密码/)
    assert.match(copy.steps[3], /重启微信|自动登录/)
    assert.match(copy.steps[3], /无需操作微信/)
    assert.match(copy.busy, /系统授权/)
    assert.match(copy.busy, /重启微信/)
    assert.match(copy.hint, /SIP/)
    assert.match(copy.hint, /WEFLOW_NO_WECHAT_RESTART/)
    assert.doesNotMatch(JSON.stringify(copy), /codesign|重签/)
  })

  it('gives macOS the 300 second budget and leaves other platforms unchanged', () => {
    assert.equal(databaseKeyAcquisitionSeconds('darwin', 120), MAC_DATABASE_KEY_WAIT_SECONDS)
    assert.equal(MAC_DATABASE_KEY_WAIT_SECONDS, 300)
    assert.equal(databaseKeyAcquisitionSeconds('win32', 120), 120)
    assert.equal(databaseKeyAcquisitionSeconds(undefined, 180), 180)
  })
})
