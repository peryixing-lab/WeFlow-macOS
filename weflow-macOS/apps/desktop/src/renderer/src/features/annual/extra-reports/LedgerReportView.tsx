import { useState } from 'react'
import { Eye, EyeOff } from 'lucide-react'
import type { WeFlowLiteLedgerReport } from '../../../../../shared/aggregate-analysis'
import { useReportRun } from '../hooks/use-report-run'
import { ledgerFolderName, ledgerHeading, ledgerTitle, NO_YEAR_COUNTS, type ReportPeriod } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { ReportPerson } from '../report-shell/ReportPerson'
import { dateLabel, formatNumber, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { formatMoney } from './shared/ledger-format'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'overview', title: '账单总览' },
  { id: 'transfers', title: '转账往来排行' },
  { id: 'red-packets', title: '红包与祝福语' },
  { id: 'peaks', title: '节日高峰与月度流水' },
  { id: 'closing', title: '尾声' }
] as const

export { formatMoney }

export function ledgerSummary(report: WeFlowLiteLedgerReport, masked: boolean): SummaryLine[] {
  const o = report.overview
  const lines: SummaryLine[] = [
    { label: '发出转账', value: `${withUnit(o.transferSentCount, '笔')} · ${formatMoney(o.transferSentCents, masked)}` },
    { label: '收到转账', value: `${withUnit(o.transferReceivedCount, '笔')} · ${formatMoney(o.transferReceivedCents, masked)}` },
    { label: '私聊发红包', value: withUnit(o.redPacketSentCount, '个') },
    { label: '私聊收红包', value: withUnit(o.redPacketReceivedCount, '个') },
    { label: '群聊红包记录', value: withUnit(o.redPacketGroupCount, '个') }
  ]
  if (report.highlights.maxTransfer) {
    lines.push({ label: '单笔最高转账', value: `${formatMoney(report.highlights.maxTransfer.amountCents, masked)} · ${dateLabel(report.highlights.maxTransfer.date)}` })
  }
  return lines
}

export function LedgerReportView({ accountId, accountEpoch, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const [masked, setMasked] = useState(true)
  const run = useReportRun({ accountId, accountEpoch, scope: 'ledger', period })
  const report = run.phase === 'running' ? null : run.report
  const title = ledgerTitle(period)
  const totalTx = report
    ? report.overview.transferSentCount + report.overview.transferReceivedCount
      + report.overview.redPacketSentCount + report.overview.redPacketReceivedCount + report.overview.redPacketGroupCount
    : 0
  const chapters = report ? (totalTx > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[5]]) : []

  const maskButton = <button type="button" className="analytics-button extra-mask-toggle"
    aria-pressed={masked} onClick={() => setMasked(current => !current)}>
    {masked ? <Eye size={14} aria-hidden="true" /> : <EyeOff size={14} aria-hidden="true" />}
    {masked ? '显示金额' : '隐藏金额'}
  </button>

  return <ReportShell kind="ledger" heading={ledgerHeading()} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={ledgerFolderName(period)} actions={maskButton}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="年度人情账单"
          question={period === 'all' ? '那些有来有往的心意' : `${period} 年的人情往来`}
          headline={<Figure value={formatNumber(totalTx)} unit="笔" label="已去重转账与红包记录" />}
          lead={masked ? '当前处于隐私脱敏模式，右上角可一键切换显示具体金额。' : '已按转账 ID 自动去除收款确认回显，每笔转账仅统计一次。'} />
      }
      if (chapter.id === 'overview') {
        const o = report.overview
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="账单总览" question="这一年，红包与转账有多少笔？">
          <MetricGrid label="转账与红包汇总" tiles={[
            { label: '发出转账', value: formatMoney(o.transferSentCents, masked), hint: withUnit(o.transferSentCount, '笔'), accent: 'quantity' },
            { label: '收到转账', value: formatMoney(o.transferReceivedCents, masked), hint: withUnit(o.transferReceivedCount, '笔'), accent: 'quantity' },
            { label: '私聊红包', value: formatNumber(o.redPacketSentCount + o.redPacketReceivedCount), unit: '个', hint: `发 ${o.redPacketSentCount} · 收 ${o.redPacketReceivedCount}`, accent: 'people' },
            { label: '群聊红包', value: formatNumber(o.redPacketGroupCount), unit: '个', accent: 'time' }
          ]} />
          {report.highlights.specialAmounts.length > 0 && <ul className="extra-phrase-cloud" aria-label="仪式感金额">
            {report.highlights.specialAmounts.map(s => <li key={s.amountCents} className="extra-phrase-chip" data-tier="1">
              <span>{s.label}</span><small>×{s.count}</small>
            </li>)}
          </ul>}
        </Chapter>
      }
      if (chapter.id === 'transfers') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="转账往来排行" question="你和谁的账目往来最频繁？" accent="people"
          lead={report.highlights.maxTransfer ? `单笔最大转账发生在 ${dateLabel(report.highlights.maxTransfer.date)}，金额 ${formatMoney(report.highlights.maxTransfer.amountCents, masked)}。` : '暂无转账记录。'}>
          <RankBars label="人情往来好友榜" emptyText="没有私聊红包或转账往来。" items={report.topPartners.map(p => ({
            key: p.conversationId,
            label: p.displayName || p.conversationId,
            value: p.transferSentCents + p.transferReceivedCents || p.transferCount + p.redPacketSent + p.redPacketReceived,
            valueText: masked ? `${p.transferCount + p.redPacketSent + p.redPacketReceived} 笔` : formatMoney(p.transferSentCents + p.transferReceivedCents, false),
            meta: `转账 ${p.transferCount} 笔（出 ${formatMoney(p.transferSentCents, masked)} / 入 ${formatMoney(p.transferReceivedCents, masked)}）· 红包发 ${p.redPacketSent} 收 ${p.redPacketReceived}`,
            prefix: <ReportPerson accountId={accountId} username={p.conversationId} reportedName={p.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      if (chapter.id === 'red-packets') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="红包与祝福语" question="大家在红包封面上写下了什么？">
          <div className="extra-two-col">
            <div>
              <h3 className="extra-col-head">群红包最热闹</h3>
              <RankBars label="群红包排行" emptyText="暂无群红包记录。" items={report.topRedPacketGroups.map(g => ({
                key: g.conversationId,
                label: g.displayName || g.conversationId,
                value: g.count,
                valueText: withUnit(g.count, '个'),
                meta: `其中我发了 ${g.sent} 个`
              }))} />
            </div>
            <div>
              <h3 className="extra-col-head">高频红包祝福语</h3>
              {report.topBlessings.length > 0
                ? <ul className="extra-phrase-cloud" aria-label="红包祝福语">
                  {report.topBlessings.map((b, idx) => <li key={b.text} className="extra-phrase-chip" data-tier={idx < 2 ? '1' : undefined}>
                    <span>{b.text}</span><small>×{b.count}</small>
                  </li>)}
                </ul>
                : <Missing>没有提取到红包祝福语。</Missing>}
            </div>
          </div>
        </Chapter>
      }
      if (chapter.id === 'peaks') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="节日高峰与月度流水" question="哪些日子红包飞得最多？" accent="time">
          <RankBars label="红包转账高峰日" emptyText="暂无高峰日期。" items={report.peakDays.map(d => ({
            key: d.date,
            label: dateLabel(d.date),
            value: d.totalCount,
            valueText: `${withUnit(d.totalCount, '笔')}${d.transferCents > 0 ? ` · ${formatMoney(d.transferCents, masked)}` : ''}`
          }))} />
          <RankBars label="月度往来趋势" items={report.monthly.map(m => ({
            key: m.month,
            label: m.month,
            value: m.transferSentCents + m.transferReceivedCents + m.redPacketCount * 100,
            valueText: `红包 ${m.redPacketCount} 个`,
            meta: `转出 ${formatMoney(m.transferSentCents, masked)} · 转入 ${formatMoney(m.transferReceivedCents, masked)}`
          }))} />
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="人情往来，一页看完">
        {totalTx === 0 && <Missing>这段时间没有检测到红包或转账记录。</Missing>}
        <SummaryIndex accountId={accountId} label="年度人情账单总结" lines={ledgerSummary(report, masked)} />
      </Chapter>
    })}
  </ReportShell>
}
