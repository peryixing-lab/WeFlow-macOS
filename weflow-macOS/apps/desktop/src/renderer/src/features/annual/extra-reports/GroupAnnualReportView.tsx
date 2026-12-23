import type { WeFlowLiteGroupAnnualReport } from '../../../../../shared/aggregate-analysis'
import { ChatAvatar } from '../../../components/workspace/ChatAvatar'
import { useReportNamePreference } from '../annual-preferences'
import { usePerson } from '../hooks/use-person'
import { useReportRun } from '../hooks/use-report-run'
import {
  groupAnnualFolderName, groupAnnualHeading, groupAnnualTitle, NO_YEAR_COUNTS, type ReportPeriod
} from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { dateLabel, dateRangeLabel, formatNumber, formatPercent, ratio, weekdayHourLabel, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { RhythmHeatmap } from '../report-shell/RhythmHeatmap'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'overview', title: '群聊概览' },
  { id: 'senders', title: '龙王榜' },
  { id: 'rhythm', title: '作息波纹' },
  { id: 'personas', title: '群内人设' },
  { id: 'repeater', title: '复读机与热词' },
  { id: 'me', title: '我的群聊角色' },
  { id: 'closing', title: '尾声' }
] as const

function SenderName({ accountId, senderId, displayName, isSelf }: { accountId: string; senderId: string; displayName?: string; isSelf?: boolean }) {
  const preference = useReportNamePreference()
  const person = usePerson(accountId, senderId, isSelf ? '我' : (displayName ?? ''))
  const fallback = displayName?.trim()
  return <>{isSelf ? '我' : (preference !== 'id' && person.name === senderId && fallback ? fallback : person.name)}</>
}

function SenderRankList({ accountId, senders }: { accountId: string; senders: WeFlowLiteGroupAnnualReport['topSenders'] }) {
  if (!senders.length) return <Missing>没有可统计的发言成员。</Missing>
  const max = Math.max(1, senders[0]?.messages ?? 1)
  return <ol className="extra-rank-list" aria-label="群内发言排行">
    {senders.slice(0, 10).map((sender, idx) => <SenderRankItem key={sender.senderId} accountId={accountId} sender={sender} rank={idx + 1} max={max} />)}
  </ol>
}

function SenderRankItem({ accountId, sender, rank, max }: {
  accountId: string
  sender: WeFlowLiteGroupAnnualReport['topSenders'][number]
  rank: number
  max: number
}) {
  const preference = useReportNamePreference()
  const person = usePerson(accountId, sender.senderId, sender.isSelf ? '我' : (sender.displayName ?? ''))
  const fallback = sender.displayName?.trim()
  const label = sender.isSelf ? '我' : (preference !== 'id' && person.name === sender.senderId && fallback ? fallback : person.name)
  const pct = Math.max(2, Math.round((sender.messages / max) * 1000) / 10)
  return <li className="extra-rank-row">
    <span className="extra-rank-num" data-top={rank <= 3 ? 'true' : undefined}>{rank}</span>
    <span className="extra-rank-prefix"><ChatAvatar className="report-avatar" accountId={accountId} username={sender.senderId} uri={person.avatarUri} name={label} /></span>
    <div className="extra-rank-main">
      <div className="extra-rank-line">
        <strong className="extra-rank-label">{label}</strong>
        <span className="extra-rank-value">{withUnit(sender.messages, '条')} · {formatPercent(sender.share)}</span>
      </div>
      <div className="extra-rank-track" aria-hidden="true"><span className="extra-rank-fill" style={{ width: `${pct}%` }} /></div>
      <small className="extra-rank-meta">活跃 {sender.activeDays} 天 · 深夜 {sender.nightMessages} 条 · 表情 {sender.emojiCount} 个</small>
    </div>
  </li>
}

export function groupAnnualSummary(report: WeFlowLiteGroupAnnualReport): SummaryLine[] {
  const lines: SummaryLine[] = []
  if (report.overview.totalMessages > 0) lines.push({ label: '群聊消息', value: withUnit(report.overview.totalMessages, '条') })
  lines.push({ label: '活跃成员', value: withUnit(report.overview.distinctSenders, '位') })
  if (report.overview.myRank !== null) lines.push({ label: '我的发言排名', value: `第 ${report.overview.myRank} 名` })
  if (report.heatmap.peak) lines.push({ label: '最热闹时段', value: weekdayHourLabel(report.heatmap.peak.weekday, report.heatmap.peak.hour) })
  if (report.streak) lines.push({ label: '最长连续开聊', value: withUnit(report.streak.days, '天') })
  if (report.repeater) lines.push({ label: '年度复读金句', value: `「${report.repeater.text}」 ×${report.repeater.maxChain}` })
  return lines
}

export function GroupAnnualReportView({ accountId, accountEpoch, conversationId, displayName, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  conversationId: string
  displayName: string
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const run = useReportRun({ accountId, accountEpoch, scope: 'group_annual', period, conversationId })
  const report = run.phase === 'running' ? null : run.report
  const groupName = displayName || report?.displayName || conversationId
  const title = groupAnnualTitle(groupName, period)
  const chapters = report ? (report.overview.totalMessages > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[1], CHAPTERS[7]]) : []

  return <ReportShell kind="group_annual" heading={groupAnnualHeading(groupName)} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={groupAnnualFolderName(groupName, period)}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="单群年度报告"
          question={`${period === 'all' ? '全部时间' : `${period} 年`}，${groupName}`}
          headline={<Figure value={formatNumber(report.overview.totalMessages)} unit="条" label="群内累计消息" />}
          lead={report.overview.totalMessages > 0
            ? `${report.overview.distinctSenders} 位成员在 ${report.overview.activeDays} 天里一起刷屏。`
            : '这段时间该群没有可统计的消息。'} />
      }
      if (chapter.id === 'overview') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="群聊概览" question="这一年，这个群有多热闹？"
          lead={report.busiestDay ? `最热闹的一天是 ${dateLabel(report.busiestDay.date)}，单日刷出 ${withUnit(report.busiestDay.messages, '条')}消息。` : '群聊消息总览。'}>
          <MetricGrid label="群聊核心指标" tiles={[
            { label: '群内总消息', value: formatNumber(report.overview.totalMessages), unit: '条', accent: 'quantity' },
            { label: '我发出', value: formatNumber(report.overview.myMessages), unit: '条', hint: `占 ${formatPercent(report.overview.myShare)}`, accent: 'quantity' },
            { label: '活跃成员', value: formatNumber(report.overview.distinctSenders), unit: '位', accent: 'people' },
            { label: '活跃天数', value: formatNumber(report.overview.activeDays), unit: '天', accent: 'time' }
          ]} />
          {report.streak && <p className="extra-cover-note">最长连续 {report.streak.days} 天每天有人说话（{dateRangeLabel(report.streak.startDate, report.streak.endDate)}）。</p>}
        </Chapter>
      }
      if (chapter.id === 'senders') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="龙王榜" question="谁是这个群的气氛担当？"
          accent="people" lead={report.overview.myRank ? `你在本群发言排名第 ${report.overview.myRank} 名。` : '你在本群保持低调围观。'}>
          <SenderRankList accountId={accountId} senders={report.topSenders} />
        </Chapter>
      }
      if (chapter.id === 'rhythm') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="作息波纹" question="大家最爱什么时候在群里聊天？"
          accent="time" lead={report.heatmap.peak ? `最高峰出现在${weekdayHourLabel(report.heatmap.peak.weekday, report.heatmap.peak.hour)}，累计 ${withUnit(report.heatmap.peak.messages, '条')}。` : '暂无时段数据。'}>
          <RhythmHeatmap counts={report.heatmap.weekdayHourCounts} title="群聊时段热力图" />
          <RankBars label="月度消息趋势" items={report.monthly.map(m => ({
            key: m.month,
            label: m.month,
            value: m.total,
            valueText: withUnit(m.total, '条'),
            meta: `我发 ${m.mine} 条`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'personas') {
        const p = report.personas
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="群内人设" question="群里的四大头衔花落谁家？" accent="people">
          <div className="extra-card-grid">
            <div className="extra-info-card">
              <span className="extra-info-card-kicker">深夜守群人</span>
              <span className="extra-info-card-value">{p.nightOwl ? <SenderName accountId={accountId} senderId={p.nightOwl.senderId} displayName={p.nightOwl.displayName} /> : '暂无'}</span>
              <p className="extra-info-card-note">{p.nightOwl ? `22:00–05:00 发言 ${p.nightOwl.messages} 条（占深夜 ${formatPercent(ratio(p.nightOwl.messages, p.nightOwl.totalNightMessages))}）` : '深夜没有人说话'}</p>
            </div>
            <div className="extra-info-card">
              <span className="extra-info-card-kicker">话题发起王</span>
              <span className="extra-info-card-value">{p.topicStarter ? <SenderName accountId={accountId} senderId={p.topicStarter.senderId} displayName={p.topicStarter.displayName} /> : '暂无'}</span>
              <p className="extra-info-card-note">{p.topicStarter ? `在安静 30 分钟后率先开口 ${p.topicStarter.starts} 次` : '暂无话题破冰记录'}</p>
            </div>
            <div className="extra-info-card">
              <span className="extra-info-card-kicker">斗图之王</span>
              <span className="extra-info-card-value">{p.emojiKing ? <SenderName accountId={accountId} senderId={p.emojiKing.senderId} displayName={p.emojiKing.displayName} /> : '暂无'}</span>
              <p className="extra-info-card-note">{p.emojiKing ? `全年甩出 ${p.emojiKing.count} 个表情包` : '群里很少发表情'}</p>
            </div>
            <div className="extra-info-card">
              <span className="extra-info-card-kicker">散财童子</span>
              <span className="extra-info-card-value">{p.redPacketKing ? <SenderName accountId={accountId} senderId={p.redPacketKing.senderId} displayName={p.redPacketKing.displayName} /> : '暂无'}</span>
              <p className="extra-info-card-note">{p.redPacketKing ? `共发出 ${p.redPacketKing.count} 个群红包` : '暂无群红包记录'}</p>
            </div>
          </div>
        </Chapter>
      }
      if (chapter.id === 'repeater') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="复读机与热词" question="大家的集体记忆是哪句话？">
          {report.repeater
            ? <div className="extra-quote-box">
              <p className="extra-quote-text">「{report.repeater.text}」</p>
              <p className="extra-quote-meta">最长连续复读 {report.repeater.maxChain} 次 · 累计复读 {report.repeater.totalRepeats} 次</p>
            </div>
            : <Missing>还没有形成连续复读的热梗。</Missing>}
          {report.phrases.length > 0 && <ul className="extra-phrase-cloud" aria-label="群内热词">
            {report.phrases.slice(0, 18).map((item, idx) => <li key={item.text} className="extra-phrase-chip" data-tier={idx < 3 ? '1' : idx < 8 ? '2' : undefined}>
              <span>{item.text}</span><small>×{item.count}</small>
            </li>)}
          </ul>}
        </Chapter>
      }
      if (chapter.id === 'me') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="我的群聊角色" question="在这个群里，我留下了什么？">
          <MetricGrid label="我的群聊数据" tiles={[
            { label: '我的发言', value: formatNumber(report.overview.myMessages), unit: '条', accent: 'quantity' },
            { label: '我的排名', value: report.overview.myRank ? `#${report.overview.myRank}` : '未上榜', accent: 'people' },
            { label: '被 @ 我', value: formatNumber(report.mentions.mentionsToMe), unit: '次', accent: 'time' },
            { label: '@ 所有人', value: formatNumber(report.mentions.mentionsAll), unit: '次', accent: 'time' }
          ]} />
          {report.myPhrases.length > 0 && <ul className="extra-phrase-cloud" aria-label="我在这个群常说的话">
            {report.myPhrases.map(item => <li key={item.text} className="extra-phrase-chip"><span>{item.text}</span><small>×{item.count}</small></li>)}
          </ul>}
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question={`${groupName}，一页看完`}>
        <SummaryIndex accountId={accountId} label="群聊年度总结" lines={groupAnnualSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
