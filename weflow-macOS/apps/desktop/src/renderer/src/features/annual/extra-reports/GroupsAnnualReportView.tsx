import type { WeFlowLiteGroupsAnnualReport } from '../../../../../shared/aggregate-analysis'
import { useReportRun } from '../hooks/use-report-run'
import { groupsAnnualFolderName, groupsAnnualHeading, groupsAnnualTitle, NO_YEAR_COUNTS, type ReportPeriod } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { dateLabel, formatNumber, formatPercent, ratio, weekdayHourLabel, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { RhythmHeatmap } from '../report-shell/RhythmHeatmap'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'overview', title: '群聊版图' },
  { id: 'top-groups', title: '最活跃的群' },
  { id: 'roles', title: '话痨与潜水榜' },
  { id: 'mentions', title: '年度被 @ 盘点' },
  { id: 'rhythm', title: '工作日与周末节奏' },
  { id: 'closing', title: '尾声' }
] as const

export function groupsAnnualSummary(report: WeFlowLiteGroupsAnnualReport): SummaryLine[] {
  const lines: SummaryLine[] = []
  lines.push({ label: '活跃群聊', value: withUnit(report.overview.activeGroups, '个') })
  lines.push({ label: '群聊总消息', value: withUnit(report.overview.totalMessages, '条') })
  lines.push({ label: '我的发言占比', value: formatPercent(report.overview.myShare) })
  if (report.topGroups[0]) lines.push({ label: '最热闹的群', value: `${report.topGroups[0].displayName} · ${withUnit(report.topGroups[0].messages, '条')}` })
  lines.push({ label: '被点名 @ 我', value: withUnit(report.mentions.mentionTotal, '次') })
  lines.push({ label: '@ 所有人', value: withUnit(report.mentions.mentionAllTotal, '次') })
  if (report.rhythm.busiestDay) lines.push({ label: '最吵的一天', value: `${dateLabel(report.rhythm.busiestDay.date)} · ${withUnit(report.rhythm.busiestDay.messages, '条')}` })
  return lines
}

export function GroupsAnnualReportView({ accountId, accountEpoch, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const run = useReportRun({ accountId, accountEpoch, scope: 'groups_annual', period })
  const report = run.phase === 'running' ? null : run.report
  const title = groupsAnnualTitle(period)
  const chapters = report ? (report.overview.totalMessages > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[1], CHAPTERS[6]]) : []

  return <ReportShell kind="groups_annual" heading={groupsAnnualHeading()} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={groupsAnnualFolderName(period)}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="全群聊年度报告"
          question={period === 'all' ? '这些年的群聊版图' : `${period} 年的群聊版图`}
          headline={<Figure value={formatNumber(report.overview.activeGroups)} unit="个群" label={`共沉淀 ${withUnit(report.overview.totalMessages, '条')}群消息`} />}
          lead={report.overview.myMessages > 0
            ? `其中你亲自发出了 ${withUnit(report.overview.myMessages, '条')}，占比 ${formatPercent(report.overview.myShare)}。`
            : '这段时间没有可统计的群聊消息。'} />
      }
      if (chapter.id === 'overview') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="群聊版图" question="你在群聊里有多活跃？">
          <MetricGrid label="全群聊概览" tiles={[
            { label: '活跃群聊', value: formatNumber(report.overview.activeGroups), unit: '个', hint: `共扫描 ${report.overview.groupsAnalyzed} 个`, accent: 'people' },
            { label: '群消息总数', value: formatNumber(report.overview.totalMessages), unit: '条', accent: 'quantity' },
            { label: '我的发言', value: formatNumber(report.overview.myMessages), unit: '条', hint: `占比 ${formatPercent(report.overview.myShare)}`, accent: 'quantity' },
            { label: '活跃天数', value: formatNumber(report.overview.activeDays), unit: '天', accent: 'time' }
          ]} />
        </Chapter>
      }
      if (chapter.id === 'top-groups') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="最活跃的群" question="哪些群占据了你的消息列表？"
          lead={report.topGroups[0] ? `「${report.topGroups[0].displayName}」全年以 ${withUnit(report.topGroups[0].messages, '条')}消息高居榜首。` : '暂无群聊排行。'}>
          <RankBars label="最活跃群聊排行" items={report.topGroups.slice(0, 10).map(g => ({
            key: g.conversationId,
            label: g.displayName || g.conversationId,
            value: g.messages,
            valueText: withUnit(g.messages, '条'),
            meta: `我发 ${g.mine} 条 · ${g.distinctSenders} 人参与 · 工作时间 ${formatPercent(g.workdayShare)}`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'roles') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="话痨与潜水榜" question="哪里是你的主场，哪里只有围观？">
          <div className="extra-two-col">
            <div>
              <h3 className="extra-col-head">我最能聊的群</h3>
              <RankBars label="我发言最多的群" emptyText="还没有你在群里的发言。" items={report.mostSpokenGroups.slice(0, 6).map(g => ({
                key: g.conversationId,
                label: g.displayName || g.conversationId,
                value: g.mine,
                valueText: withUnit(g.mine, '条'),
                meta: g.myRank ? `群内第 ${g.myRank} 名` : undefined
              }))} />
            </div>
            <div>
              <h3 className="extra-col-head">我最爱潜水的群</h3>
              <RankBars label="我潜水最多的群" emptyText="没有达到 50 条消息的潜水群。" items={report.lurkerGroups.slice(0, 6).map(g => ({
                key: g.conversationId,
                label: g.displayName || g.conversationId,
                value: g.messages,
                valueText: `仅发 ${g.mine} 条`,
                accent: 'muted',
                meta: `总计 ${withUnit(g.messages, '条')} · 参与度 ${formatPercent(ratio(g.mine, g.messages))}`
              }))} />
            </div>
          </div>
        </Chapter>
      }
      if (chapter.id === 'mentions') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="年度被 @ 盘点" question="这一年，大家点名了你多少次？" accent="time">
          <MetricGrid label="被 @ 统计" tiles={[
            { label: '被点名 @ 我', value: formatNumber(report.mentions.mentionTotal), unit: '次', accent: 'people' },
            { label: '@ 所有人', value: formatNumber(report.mentions.mentionAllTotal), unit: '次', accent: 'time' }
          ]} />
          <RankBars label="最常 @ 你的群" emptyText="今年没有被 @ 的记录。" items={report.mentions.topGroups.slice(0, 8).map(g => ({
            key: g.conversationId,
            label: g.displayName || g.conversationId,
            value: g.mentions + g.mentionsAll,
            valueText: withUnit(g.mentions + g.mentionsAll, '次'),
            meta: `@我 ${g.mentions} 次 · @所有人 ${g.mentionsAll} 次`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'rhythm') {
        const total = report.rhythm.workdayMessages + report.rhythm.offhoursMessages
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="工作日与周末节奏" question="群消息更爱在上班还是下班爆发？" accent="time"
          lead={report.rhythm.heatmap.peak ? `最高峰在${weekdayHourLabel(report.rhythm.heatmap.peak.weekday, report.rhythm.heatmap.peak.hour)}，工作时段占 ${formatPercent(ratio(report.rhythm.workdayMessages, total))}。` : '暂无时段统计。'}>
          <MetricGrid label="工作与非工作时段群消息" tiles={[
            { label: '工作时段', value: formatNumber(report.rhythm.workdayMessages), unit: '条', hint: `占比 ${formatPercent(ratio(report.rhythm.workdayMessages, total))}`, accent: 'time' },
            { label: '下班与周末', value: formatNumber(report.rhythm.offhoursMessages), unit: '条', hint: `占比 ${formatPercent(ratio(report.rhythm.offhoursMessages, total))}`, accent: 'quantity' }
          ]} />
          <RhythmHeatmap counts={report.rhythm.heatmap.weekdayHourCounts} title="全群聊作息热力图" />
          {report.myPhrases.length > 0 && <ul className="extra-phrase-cloud" aria-label="群聊常用语">
            {report.myPhrases.slice(0, 12).map(p => <li key={p.text} className="extra-phrase-chip"><span>{p.text}</span><small>×{p.count}</small></li>)}
          </ul>}
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="全部群聊，一页看完">
        {report.overview.totalMessages === 0 && <Missing>没有检测到群聊记录。</Missing>}
        <SummaryIndex accountId={accountId} label="全群聊年度总结" lines={groupsAnnualSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
