import { useMemo } from 'react'
import type { WeFlowLiteCircleReport } from '../../../../../shared/aggregate-analysis'
import type { CircleMemberPick } from '../annual-view-state'
import { useReportRun } from '../hooks/use-report-run'
import { circleFolderName, circleHeading, circleTitle, NO_YEAR_COUNTS, type ReportPeriod } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { ReportPerson } from '../report-shell/ReportPerson'
import { formatDuration, formatNumber, formatPercent, unixDate, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'totals', title: '消息量与字数对比' },
  { id: 'monthly', title: '月度活跃对比' },
  { id: 'awards', title: '维度冠军榜' },
  { id: 'rhythm', title: '深夜与回复速度' },
  { id: 'phrases', title: '共同口头禅' },
  { id: 'closing', title: '尾声' }
] as const

export function circleSummary(report: WeFlowLiteCircleReport): SummaryLine[] {
  const lines: SummaryLine[] = [
    { label: '对比好友数', value: withUnit(report.overview.memberCount, '位') },
    { label: '小圈子总消息', value: withUnit(report.overview.totalMessages, '条') }
  ]
  if (report.awards.mostMessages) {
    lines.push({ label: '话痨冠军', value: withUnit(report.awards.mostMessages.valueNumber, '条'), person: report.awards.mostMessages })
  }
  if (report.awards.longestStreak) {
    lines.push({ label: '最长火花', value: withUnit(report.awards.longestStreak.valueNumber, '天'), person: report.awards.longestStreak })
  }
  if (report.awards.fastestPeerReply) {
    lines.push({ label: '秒回之王', value: formatDuration(report.awards.fastestPeerReply.valueNumber), person: report.awards.fastestPeerReply })
  }
  return lines
}

export function CircleReportView({ accountId, accountEpoch, members, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  members: readonly CircleMemberPick[]
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const conversationIds = useMemo(() => members.map(m => m.conversationId), [members])
  const memberNames = useMemo(() => members.map(m => m.displayName), [members])
  const run = useReportRun({ accountId, accountEpoch, scope: 'circle', period, conversationIds })
  const report = run.phase === 'running' ? null : run.report
  const title = circleTitle(memberNames, period)
  const chapters = report ? (report.overview.totalMessages > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[6]]) : []

  return <ReportShell kind="circle" heading={circleHeading(members.length)} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={circleFolderName(members.length, period)}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="小圈子对比报告"
          question={period === 'all' ? `${members.length} 位重要的人，全部时间` : `${period} 年的 ${members.length} 人小圈子`}
          headline={<Figure value={formatNumber(report.overview.totalMessages)} unit="条" label="你们共同写下的消息总量" />}
          lead={report.overview.totalMessages > 0
            ? `在 ${report.overview.activeDays} 个活跃的日子里，你们一起构成了我最核心的社交圈。`
            : '这段时间你们之间没有可统计的私聊消息。'} />
      }
      if (chapter.id === 'totals') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="消息量与字数对比" question="谁承包了你的聊天主力位置？">
          <MetricGrid label="小圈子总计" tiles={[
            { label: '圈内消息', value: formatNumber(report.overview.totalMessages), unit: '条', accent: 'quantity' },
            { label: '我发出', value: formatNumber(report.overview.sentMessages), unit: '条', accent: 'quantity' },
            { label: '我收到', value: formatNumber(report.overview.receivedMessages), unit: '条', accent: 'people' },
            { label: '共同活跃日', value: formatNumber(report.overview.activeDays), unit: '天', accent: 'time' }
          ]} />
          <div className="extra-member-table" role="table" aria-label="成员消息量对比">
            <div className="extra-member-row" data-head="true" role="row">
              <span role="columnheader">好友</span>
              <span className="extra-member-cell-num" role="columnheader">总消息</span>
              <span className="extra-member-cell-num" role="columnheader">我发 / TA发</span>
              <span className="extra-member-cell-num" role="columnheader">字数(总)</span>
              <span className="extra-member-cell-num" role="columnheader">活跃天数</span>
              <span className="extra-member-cell-num" role="columnheader">最长连续</span>
            </div>
            {report.members.map(m => <div key={m.conversationId} className="extra-member-row" role="row">
              <ReportPerson accountId={accountId} username={m.conversationId} reportedName={m.displayName} size="sm" />
              <span className="extra-member-cell-num">{formatNumber(m.totalMessages)}</span>
              <span className="extra-member-cell-num">{formatNumber(m.sent)} / {formatNumber(m.received)}</span>
              <span className="extra-member-cell-num">{formatNumber(m.wordsMine + m.wordsPeer)}</span>
              <span className="extra-member-cell-num">{m.activeDays} 天</span>
              <span className="extra-member-cell-num">{m.longestStreakDays} 天</span>
            </div>)}
          </div>
        </Chapter>
      }
      if (chapter.id === 'monthly') {
        const maxMonth = Math.max(1, ...report.monthly.map(m => m.counts.reduce((a, b) => a + b, 0)))
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="月度活跃对比" question="这一年里，是谁轮流陪在你身边？" accent="time">
          <div className="extra-circle-legend">
            {report.members.map((m, idx) => <span key={m.conversationId} className="extra-circle-legend-item">
              <span className="extra-circle-dot" data-member={String(idx)} aria-hidden="true" />
              <span>{m.displayName || m.conversationId}</span>
            </span>)}
          </div>
          <div className="extra-circle-bars" aria-label="月度堆叠活跃对比">
            {report.monthly.map(item => {
              const sum = item.counts.reduce((a, b) => a + b, 0)
              return <div key={item.month} className="extra-circle-month">
                <span className="extra-circle-month-label">{report.year !== null ? `${Number(item.month.slice(5))}月` : `${item.month.slice(2, 4)}/${Number(item.month.slice(5))}`}</span>
                <div className="extra-circle-stack" aria-label={`${item.month} 合计 ${sum} 条`}>
                  {item.counts.map((c, idx) => c > 0 ? <span key={idx} className="extra-circle-seg" data-member={String(idx)} style={{ width: `${(c / maxMonth) * 100}%` }} /> : null)}
                </div>
              </div>
            })}
          </div>
        </Chapter>
      }
      if (chapter.id === 'awards') {
        const a = report.awards
        const cards = [
          { kicker: '话痨冠军', winner: a.mostMessages, text: (v: number) => withUnit(v, '条') },
          { kicker: '我回最快', winner: a.fastestMyReply, text: (v: number) => `平均 ${formatDuration(v)}` },
          { kicker: '秒回之王', winner: a.fastestPeerReply, text: (v: number) => `平均 ${formatDuration(v)}` },
          { kicker: '深夜搭子', winner: a.mostNight, text: (v: number) => `深夜 ${withUnit(v, '条')}` },
          { kicker: '最长火花', winner: a.longestStreak, text: (v: number) => `连续 ${withUnit(v, '天')}` },
          { kicker: '最势均力敌', winner: a.mostBalanced, text: (v: number) => `均衡度 ${formatPercent(v)}` },
          { kicker: '认识最早', winner: a.earliestKnown, text: (v: number) => unixDate(v, report.utcOffsetMinutes) ?? '—' }
        ]
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="维度冠军榜" question="小圈子里的各项之最归谁？" accent="people">
          <div className="extra-card-grid">
            {cards.map(c => <div key={c.kicker} className="extra-info-card">
              <span className="extra-info-card-kicker">{c.kicker}</span>
              <div className="extra-info-card-value">
                {c.winner ? <ReportPerson accountId={accountId} username={c.winner.conversationId} reportedName={c.winner.displayName} size="sm" /> : '暂无'}
              </div>
              <p className="extra-info-card-note">{c.winner ? c.text(c.winner.valueNumber) : '数据不足'}</p>
            </div>)}
          </div>
        </Chapter>
      }
      if (chapter.id === 'rhythm') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="深夜与回复速度" question="你对谁回复最积极，和谁熬夜最多？" accent="time">
          <div className="extra-member-table" role="table" aria-label="作息与回复速度对比">
            <div className="extra-member-row" data-head="true" role="row">
              <span role="columnheader">好友</span>
              <span className="extra-member-cell-num" role="columnheader">深夜占比</span>
              <span className="extra-member-cell-num" role="columnheader">我先开口</span>
              <span className="extra-member-cell-num" role="columnheader">我均回复</span>
              <span className="extra-member-cell-num" role="columnheader">TA均回复</span>
              <span className="extra-member-cell-num" role="columnheader">高峰整点</span>
            </div>
            {report.members.map(m => <div key={m.conversationId} className="extra-member-row" role="row">
              <ReportPerson accountId={accountId} username={m.conversationId} reportedName={m.displayName} size="sm" />
              <span className="extra-member-cell-num">{formatPercent(m.nightShare)}</span>
              <span className="extra-member-cell-num">{m.rateMine !== null ? formatPercent(m.rateMine) : '—'}</span>
              <span className="extra-member-cell-num">{m.myReplyAvgMs !== null ? formatDuration(m.myReplyAvgMs) : '—'}</span>
              <span className="extra-member-cell-num">{m.peerReplyAvgMs !== null ? formatDuration(m.peerReplyAvgMs) : '—'}</span>
              <span className="extra-member-cell-num">{m.peakHour !== null ? `${m.peakHour}:00` : '—'}</span>
            </div>)}
          </div>
        </Chapter>
      }
      if (chapter.id === 'phrases') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="共同口头禅" question="哪些话反复出现在你们每个人的对话里？">
          {report.sharedPhrases.length > 0
            ? <ul className="extra-phrase-cloud" aria-label="小圈子共同口头禅">
              {report.sharedPhrases.map((p, idx) => <li key={p.text} className="extra-phrase-chip" data-tier={idx < 3 ? '1' : '2'}>
                <span>{p.text}</span><small>{p.memberCount}人 · ×{p.total}</small>
              </li>)}
            </ul>
            : <Missing>暂时没有出现在 2 位及以上好友对话中的高频共同短句。</Missing>}
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="小圈子对比，一页看完">
        {report.overview.totalMessages === 0 && <Missing>没有检测到该小圈子的聊天记录。</Missing>}
        <SummaryIndex accountId={accountId} label="小圈子对比总结" lines={circleSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
