import type { WeFlowLiteChronicleReport } from '../../../../../shared/aggregate-analysis'
import { useReportRun } from '../hooks/use-report-run'
import { chronicleFolderName, chronicleHeading, chronicleTitle, NO_YEAR_COUNTS } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { ReportPerson } from '../report-shell/ReportPerson'
import { formatDuration, formatNumber, formatPercent, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'trend', title: '历年消息曲线' },
  { id: 'relay', title: '年度榜首交接' },
  { id: 'evergreen', title: '长青好友殿堂' },
  { id: 'rising', title: '近年新晋好友' },
  { id: 'shift', title: '作息演进' },
  { id: 'closing', title: '尾声' }
] as const

export function chronicleSummary(report: WeFlowLiteChronicleReport): SummaryLine[] {
  const o = report.overview
  const lines: SummaryLine[] = [
    { label: '记录跨度', value: o.earliestYear && o.latestYear ? `${o.earliestYear}–${o.latestYear}（${o.activeYears} 年）` : '暂无' },
    { label: '累计私聊消息', value: withUnit(o.totalMessages, '条') },
    { label: '聊过的好友', value: withUnit(o.totalFriends, '位') },
    { label: '累计活跃天数', value: withUnit(o.totalActiveDays, '天') }
  ]
  if (o.peakYear) lines.push({ label: '巅峰年份', value: `${o.peakYear.year} 年 · ${withUnit(o.peakYear.messages, '条')}` })
  if (report.evergreenFriends[0]) {
    const f = report.evergreenFriends[0]
    lines.push({ label: '最长青好友', value: `跨 ${f.yearsActive} 年`, person: { conversationId: f.conversationId, displayName: f.displayName } })
  }
  return lines
}

export function ChronicleReportView({ accountId, accountEpoch, years, onClose }: {
  accountId: string
  accountEpoch: number
  years: readonly number[]
  onClose(): void
}) {
  const run = useReportRun({ accountId, accountEpoch, scope: 'chronicle', period: 'all' })
  const report = run.phase === 'running' ? null : run.report
  const title = chronicleTitle()
  const chapters = report ? (report.overview.totalMessages > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[6]]) : []

  return <ReportShell kind="chronicle" heading={chronicleHeading()} title={title} period="all" years={years}
    counts={NO_YEAR_COUNTS} hidePeriodSwitcher onPeriodChange={() => undefined} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={chronicleFolderName()}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      const o = report.overview
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="跨年编年史"
          question={o.earliestYear && o.latestYear ? `${o.earliestYear} 至 ${o.latestYear}，你的社交变迁` : '你的微信时间长河'}
          headline={<Figure value={formatNumber(o.activeYears)} unit="年" label={`横跨 ${formatNumber(o.totalActiveDays)} 个活跃日子`} />}
          lead={o.peakYear ? `巅峰年份是 ${o.peakYear.year} 年，那一年留下了 ${withUnit(o.peakYear.messages, '条')}私聊记录。` : '覆盖全部历史年份的纵向回顾。'} />
      }
      if (chapter.id === 'trend') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="历年消息曲线" question="哪一年你聊得最热火朝天？">
          <MetricGrid label="跨年累计汇总" tiles={[
            { label: '累计私聊', value: formatNumber(o.totalMessages), unit: '条', accent: 'quantity' },
            { label: '聊过的好友', value: formatNumber(o.totalFriends), unit: '位', accent: 'people' },
            { label: '活跃年份', value: formatNumber(o.activeYears), unit: '年', accent: 'time' },
            { label: '巅峰年份', value: o.peakYear ? String(o.peakYear.year) : '—', accent: 'time' }
          ]} />
          <RankBars label="历年消息量" items={report.years.map(y => ({
            key: String(y.year),
            label: `${y.year} 年`,
            value: y.totalMessages,
            valueText: withUnit(y.totalMessages, '条'),
            meta: `${y.friends} 位好友 · ${y.activeDays} 天活跃 · 深夜占比 ${formatPercent(y.nightShare)}`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'relay') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="年度榜首交接" question="每一年，是谁陪你聊得最多？" accent="people">
          <ul className="extra-timeline" aria-label="历年榜首好友">
            {report.years.map(y => <li key={y.year} className="extra-timeline-row">
              <span className="extra-timeline-year">{y.year}</span>
              <div className="extra-timeline-body">
                {y.topFriend
                  ? <>
                    <ReportPerson accountId={accountId} username={y.topFriend.conversationId} reportedName={y.topFriend.displayName} size="sm" />
                    <small>占当年私聊 {formatPercent(y.topFriend.share)}{y.busiestMonth ? ` · 最忙月份 ${y.busiestMonth.month}` : ''}</small>
                  </>
                  : <strong>暂无记录</strong>}
              </div>
              <span className="extra-timeline-count">{y.topFriend ? withUnit(y.topFriend.messages, '条') : '—'}</span>
            </li>)}
          </ul>
        </Chapter>
      }
      if (chapter.id === 'evergreen') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="长青好友殿堂" question="谁跨过了最多岁月的变迁？" accent="people">
          <RankBars label="长青好友榜" emptyText="暂无多年度好友数据。" items={report.evergreenFriends.map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.yearsActive,
            valueText: `陪伴 ${f.yearsActive} 年`,
            meta: `${f.firstYear}–${f.lastYear} · 累计 ${withUnit(f.totalMessages, '条')}`,
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      if (chapter.id === 'rising') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="近年新晋好友" question="最近一年，谁在迅速走近你的生活？" accent="people">
          <RankBars label="新晋黑马好友榜" emptyText="暂无满足条件的增长好友（最近一年至少 30 条）。" items={report.risingFriends.map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.latestYearMessages - f.previousYearMessages,
            valueText: `+${formatNumber(f.latestYearMessages - f.previousYearMessages)} 条`,
            meta: `去年 ${f.previousYearMessages} 条 → 最近一年 ${f.latestYearMessages} 条`,
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      if (chapter.id === 'shift') {
        const s = report.rhythmShift
        const latestReply = report.years.at(-1)?.avgReplyMs ?? null
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="作息演进" question="这些年，你变成更早睡的人了吗？" accent="time">
          {!s
            ? <Missing>至少需要两个有记录的年份，才能对比跨年作息变化。</Missing>
            : <div className="extra-card-grid">
              <div className="extra-info-card">
                <span className="extra-info-card-kicker">深夜消息占比</span>
                <span className="extra-info-card-value">{formatPercent(s.earliestNightShare)} → {formatPercent(s.latestNightShare)}</span>
                <p className="extra-info-card-note">{s.earliestYear} 年 vs {s.latestYear} 年（22:00–05:00）</p>
              </div>
              <div className="extra-info-card">
                <span className="extra-info-card-kicker">最活跃整点</span>
                <span className="extra-info-card-value">{s.earliestPeakHour ?? '—'}:00 → {s.latestPeakHour ?? '—'}:00</span>
                <p className="extra-info-card-note">聊天高峰时段的迁徙轨迹</p>
              </div>
              <div className="extra-info-card">
                <span className="extra-info-card-kicker">日均消息量</span>
                <span className="extra-info-card-value">{Math.round(s.earliestDailyAvg)} → {Math.round(s.latestDailyAvg)} 条</span>
                <p className="extra-info-card-note">{latestReply !== null ? `最近一年平均回复 ${formatDuration(latestReply)}` : '按当年活跃天数平均'}</p>
              </div>
            </div>}
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="全部岁月，一页看完">
        {report.overview.totalMessages === 0 && <Missing>没有检测到可统计的历史私聊记录。</Missing>}
        <SummaryIndex accountId={accountId} label="跨年编年史总结" lines={chronicleSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
