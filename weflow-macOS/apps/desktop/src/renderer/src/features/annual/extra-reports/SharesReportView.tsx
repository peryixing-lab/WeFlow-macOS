import type { WeFlowLiteSharesReport } from '../../../../../shared/aggregate-analysis'
import { useReportRun } from '../hooks/use-report-run'
import { NO_YEAR_COUNTS, sharesFolderName, sharesHeading, sharesTitle, type ReportPeriod } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { ReportPerson } from '../report-shell/ReportPerson'
import { dateLabel, formatNumber, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'overview', title: '分享总览' },
  { id: 'links', title: '最爱转发的平台' },
  { id: 'mini-programs', title: '常用小程序榜' },
  { id: 'locations', title: '位置打卡足迹' },
  { id: 'pats', title: '年度拍一拍' },
  { id: 'closing', title: '尾声' }
] as const

export function sharesSummary(report: WeFlowLiteSharesReport): SummaryLine[] {
  const o = report.overview
  const lines: SummaryLine[] = [
    { label: '兴趣分享总计', value: withUnit(o.totalShares, '次') },
    { label: '网页与文章链接', value: withUnit(o.linksCount, '条') },
    { label: '小程序卡片', value: withUnit(o.miniProgramsCount, '次') },
    { label: '位置打卡', value: `${withUnit(o.locationsCount, '次')} · ${report.locations.distinctPlaces} 处地点` },
    { label: '拍一拍互动', value: withUnit(o.patsCount, '次') }
  ]
  if (report.links.topPlatforms[0]) lines.push({ label: '头号内容平台', value: report.links.topPlatforms[0].platform })
  return lines
}

export function SharesReportView({ accountId, accountEpoch, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const run = useReportRun({ accountId, accountEpoch, scope: 'shares', period })
  const report = run.phase === 'running' ? null : run.report
  const title = sharesTitle(period)
  const chapters = report ? (report.overview.totalShares > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[6]]) : []

  return <ReportShell kind="shares" heading={sharesHeading()} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={sharesFolderName(period)}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      const o = report.overview
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="分享与兴趣足迹"
          question={period === 'all' ? '你向世界递出过什么？' : `${period} 年分享过的兴趣`}
          headline={<Figure value={formatNumber(o.totalShares)} unit="次" label="链接 · 小程序 · 位置 · 拍一拍" />}
          lead={o.totalShares > 0
            ? `其中包含了 ${withUnit(o.linksCount, '条')}链接、${withUnit(o.miniProgramsCount, '个')}小程序和 ${withUnit(report.locations.distinctPlaces, '个')}不同的地点。`
            : '这段时间没有可统计的分享足迹。'} />
      }
      if (chapter.id === 'overview') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="分享总览" question="你的兴趣都流向了哪几个入口？">
          <MetricGrid label="分享类型汇总" tiles={[
            { label: '网页链接', value: formatNumber(o.linksCount), unit: '条', accent: 'quantity' },
            { label: '小程序', value: formatNumber(o.miniProgramsCount), unit: '次', accent: 'people' },
            { label: '位置打卡', value: formatNumber(o.locationsCount), unit: '次', accent: 'time' },
            { label: '拍一拍', value: formatNumber(o.patsCount), unit: '次', accent: 'people' }
          ]} />
        </Chapter>
      }
      if (chapter.id === 'links') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="最爱转发的平台" question="哪些站点承包了你的“快看这个”？">
          <RankBars label="高频转发平台" emptyText="没有提取到带域名的网页链接。" items={report.links.topPlatforms.map(p => ({
            key: p.domain,
            label: `${p.platform}（${p.domain}）`,
            value: p.count,
            valueText: withUnit(p.count, '次'),
            meta: `我发 ${p.sent} · 收到 ${p.received}`
          }))} />
          <RankBars label="最常互发链接的同好" emptyText="暂无链接互动好友。" items={report.links.topFriends.slice(0, 6).map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.count,
            valueText: withUnit(f.count, '次'),
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      if (chapter.id === 'mini-programs') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="常用小程序榜" question="哪些小程序最常出现在你们的对话里？">
          <RankBars label="小程序卡片排行" emptyText="这段时间没有分享小程序卡片。" items={report.miniPrograms.topApps.map(app => ({
            key: app.name,
            label: app.name,
            value: app.count,
            valueText: withUnit(app.count, '次'),
            meta: `我发 ${app.sent} · 收到 ${app.received}`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'locations') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="位置打卡足迹" question="你们约定见面的坐标都在哪里？" accent="time">
          <RankBars label="高频位置坐标" emptyText="这段时间没有发送位置消息。" items={report.locations.topPlaces.map(p => ({
            key: p.label,
            label: p.label,
            value: p.count,
            valueText: withUnit(p.count, '次'),
            meta: `最近一次 ${dateLabel(p.lastDate)}`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'pats') {
        const p = report.pats
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="年度拍一拍" question="谁总爱轻轻拍一下你？" accent="people">
          <MetricGrid label="拍一拍数据" tiles={[
            { label: '拍一拍总计', value: formatNumber(p.total), unit: '次', accent: 'people' },
            { label: '私聊我拍', value: formatNumber(p.sent), unit: '次', accent: 'quantity' },
            { label: '私聊被拍', value: formatNumber(p.received), unit: '次', accent: 'quantity' },
            { label: '群内拍一拍', value: formatNumber(p.groupPats), unit: '次', accent: 'time' }
          ]} />
          <RankBars label="拍一拍互动榜" emptyText="暂无私聊拍一拍记录。" items={p.topPartners.map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.count,
            valueText: withUnit(f.count, '次'),
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="兴趣与坐标，一页看完">
        {report.overview.totalShares === 0 && <Missing>没有检测到兴趣分享足迹。</Missing>}
        <SummaryIndex accountId={accountId} label="分享与兴趣足迹总结" lines={sharesSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
