import assert from 'node:assert/strict'
import test from 'node:test'
import { backView, circleView, groupAnnualView, withPeriod } from './features/annual/annual-view-state.ts'
import {
  chronicleFolderName,
  circleFolderName,
  groupAnnualFolderName,
  groupsAnnualFolderName,
  ledgerFolderName,
  mediaFolderName,
  momentsFolderName,
  sharesFolderName,
  workLifeFolderName
} from './features/annual/report-period.ts'
import { formatMoney } from './features/annual/extra-reports/shared/ledger-format.ts'

test('extra annual report views navigate back to their respective pickers or home', () => {
  const gp = { kind: 'group-picker' as const, period: 2025 }
  const ga = groupAnnualView(gp, 'r1@chatroom', '核心群')
  assert.equal(ga.kind, 'group-annual')
  assert.deepEqual(backView(withPeriod(ga, 2024)), { kind: 'group-picker', period: 2025 })
  assert.deepEqual(backView(gp), { kind: 'home' })

  const cp = { kind: 'circle-picker' as const, period: 2025 }
  assert.equal(circleView(cp, [{ conversationId: 'a', displayName: '甲' }]).kind, 'circle-picker', 'requires at least 2 members')
  const ci = circleView(cp, [{ conversationId: 'a', displayName: '甲' }, { conversationId: 'b', displayName: '乙' }])
  assert.equal(ci.kind, 'circle')
  assert.deepEqual(backView(withPeriod(ci, 'all')), { kind: 'circle-picker', period: 2025 })

  for (const kind of ['groups-annual', 'moments', 'media', 'ledger', 'worklife', 'chronicle', 'shares'] as const) {
    assert.deepEqual(backView({ kind, period: 2025 }), { kind: 'home' })
  }
})

test('extra report folder names are safe and descriptive', () => {
  const names = [
    groupAnnualFolderName('a/b:c', 2025),
    groupsAnnualFolderName('all'),
    momentsFolderName(2025),
    mediaFolderName(2025),
    ledgerFolderName(2025),
    workLifeFolderName(2025),
    chronicleFolderName(),
    sharesFolderName(2025),
    circleFolderName(3, 2025)
  ]
  for (const name of names) {
    assert.ok(name.length > 0)
    assert.doesNotMatch(name, /[\\/:*?"<>|\u0000-\u001f]/)
  }
})

test('ledger privacy mask hides exact cents when enabled', () => {
  assert.equal(formatMoney(52000, true), '¥****')
  assert.equal(formatMoney(52000, false), '¥520.00')
  assert.equal(formatMoney(123456, false), '¥1,234.56')
})
