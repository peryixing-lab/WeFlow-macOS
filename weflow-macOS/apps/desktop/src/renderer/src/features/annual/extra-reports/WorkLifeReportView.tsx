import type { WeFlowLiteWorkLifeReport } from '../../../../../shared/aggregate-analysis'
import { SplitBar } from '../../../components/charts/SplitBar'
import { useReportRun } from '../hooks/use-report-run'
import { NO_YEAR_COUNTS, workLifeFolderName, workLifeHeading, workLifeTitle, type ReportPeriod } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { formatDuration, formatNumber, formatPercent, ratio, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { RhythmHeatmap } from '../report-shell/RhythmHeatmap'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'balance', title: '工作与生活比例' },
  { id: 'enterprise', title: '企微与职场圈' },
  { id: 'after-hours', title: '下班后还在响的对话' },
  { id: 'files', title: '年度文件搬运量' },
  { id: 'battery', title: '社交电量' },
  { id: 'closing', title: '尾声' }
] as const

const formatSize = (bytes: number): string => {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`
  return `${bytes} B`
}

export function workLifeSummary(report: WeFlowLiteWorkLifeReport): SummaryLine[] {
  const o = report.overview
  const lines: SummaryLine[] = [
    { label: '工作时段消息', value: `${withUnit(o.workHoursMessages, '条')} (${formatPercent(ratio(o.workHoursMessages, o.totalMessages))})` },
    { label: '下班与周末消息', value: withUnit(o.afterHoursMessages + o.weekendMessages, '条') },
    { label: '企微消息', value: withUnit(o.enterpriseMessages, '条') },
    { label: '收发文件', value: `${withUnit(report.files.totalFiles, '份')}${report.files.totalBytes > 0 ? ` · ${formatSize(report.files.totalBytes)}` : ''}` }
  ]
  if (report.socialBattery.replyRate !== null) {
    lines.push({ label: '私聊回复率', value: formatPercent(report.socialBattery.replyRate) })
  }
  if (report.socialBattery.avgReplyMs !== null) {
    lines.push({ label: '平均响应速度', value: formatDuration(report.socialBattery.avgReplyMs) })
  }
  return lines
}

export function WorkLifeReportView({ accountId, accountEpoch, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const run = useReportRun({ accountId, accountEpoch, scope: 'worklife', period })
  const report = run.phase === 'running' ? null : run.report
  const title = workLifeTitle(period)
  const chapters = report ? (report.overview.totalMessages > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[6]]) : []

  return <ReportShell kind="worklife" heading={workLifeHeading()} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={workLifeFolderName(period)}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      const o = report.overview
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="工作与生活边界"
          question={period === 'all' ? '你的微信，是工位还是客厅？' : `${period} 年的社交电量体检`}
          headline={<Figure value={report.socialBattery.replyRate !== null ? formatPercent(report.socialBattery.replyRate) : '—'} label="收到私聊会话后的回复率" />}
          lead={`工作日 09:00–19:00 产生 ${formatPercent(ratio(o.workHoursMessages, o.totalMessages))} 的消息，下班后被群聊 @ 了 ${withUnit(o.groupMentionsAfterHours, '次')}。`} />
      }
      if (chapter.id === 'balance') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="工作与生活比例" question="消息都在什么时间占领你的屏幕？" accent="time">
          <SplitBar title="工作时段与非工作时段消息比例"
            first={{ label: '工作日 09–19', value: o.workHoursMessages, display: withUnit(o.workHoursMessages, '条') }}
            second={{ label: '下班与周末', value: o.afterHoursMessages + o.weekendMessages, display: withUnit(o.afterHoursMessages + o.weekendMessages, '条') }} />
          <MetricGrid label="时间切片汇总" tiles={[
            { label: '工作时段', value: formatNumber(o.workHoursMessages), unit: '条', accent: 'time' },
            { label: '工作日下班', value: formatNumber(o.afterHoursMessages), unit: '条', accent: 'quantity' },
            { label: '周末消息', value: formatNumber(o.weekendMessages), unit: '条', accent: 'people' },
            { label: '深夜 22–05', value: formatNumber(o.lateNightMessages), unit: '条', accent: 'time' }
          ]} />
          <RhythmHeatmap counts={report.heatmap.weekdayHourCounts} title="全年消息作息热力图" />
        </Chapter>
      }
      if (chapter.id === 'enterprise') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="企微与职场圈" question="哪些会话属于明显的工作浓度？" accent="people">
          <MetricGrid label="企业微信关联统计" tiles={[
            { label: '企微好友', value: formatNumber(o.enterpriseFriends), unit: '位', accent: 'people' },
            { label: '企微群聊', value: formatNumber(o.enterpriseGroups), unit: '个', accent: 'people' },
            { label: '企微消息', value: formatNumber(o.enterpriseMessages), unit: '条', accent: 'quantity' },
            { label: '下班被群 @', value: formatNumber(o.groupMentionsAfterHours), unit: '次', hint: `总计 ${o.groupMentionsTotal} 次`, accent: 'time' }
          ]} />
          <RankBars label="高工作浓度会话" emptyText="暂未识别出高工作浓度会话。" items={report.workChats.slice(0, 8).map(c => ({
            key: c.conversationId,
            label: c.displayName || c.conversationId,
            value: c.totalMessages,
            valueText: withUnit(c.totalMessages, '条'),
            meta: `${c.isEnterprise ? '企微 · ' : ''}${c.isGroup ? '群聊' : '私聊'} · 工作时段占比 ${formatPercent(c.workHoursShare)}`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'after-hours') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="下班后还在响的对话" question="谁最容易在非工作时间找你？" accent="time">
          <RankBars label="非工作时间打扰排行" emptyText="下班后的职场打扰非常少，边界感满分！" items={report.afterHoursDisturbers.slice(0, 8).map(c => ({
            key: c.conversationId,
            label: c.displayName || c.conversationId,
            value: c.afterHoursMessages,
            valueText: `非工作 ${withUnit(c.afterHoursMessages, '条')}`,
            meta: `${c.isEnterprise ? '企微 · ' : ''}工作时段占比 ${formatPercent(c.workHoursShare)} · 总计 ${c.totalMessages} 条`
          }))} />
        </Chapter>
      }
      if (chapter.id === 'files') {
        const f = report.files
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="年度文件搬运量" question="这一年你经手了多少份文档？">
          <MetricGrid label="文件收发汇总" tiles={[
            { label: '文件总数', value: formatNumber(f.totalFiles), unit: '份', accent: 'quantity' },
            { label: '我发出', value: formatNumber(f.sentFiles), unit: '份', accent: 'quantity' },
            { label: '我收到', value: formatNumber(f.receivedFiles), unit: '份', accent: 'people' },
            ...(f.totalBytes > 0 ? [{ label: '总计体积', value: formatSize(f.totalBytes), accent: 'time' as const }] : [])
          ]} />
          <div className="extra-two-col">
            <div>
              <h3 className="extra-col-head">按格式分布</h3>
              <RankBars label="文件格式分布" emptyText="没有可统计的文件格式。" items={f.byExtension.map(e => ({
                key: e.ext,
                label: e.ext.toUpperCase(),
                value: e.count,
                valueText: withUnit(e.count, '份'),
                meta: e.bytes > 0 ? formatSize(e.bytes) : undefined
              }))} />
            </div>
            <div>
              <h3 className="extra-col-head">文件往来最多</h3>
              <RankBars label="文件往来排行" emptyText="暂无文件往来对象。" items={f.topPartners.slice(0, 6).map(p => ({
                key: p.conversationId,
                label: p.displayName || p.conversationId,
                value: p.count,
                valueText: withUnit(p.count, '份'),
                meta: p.bytes > 0 ? formatSize(p.bytes) : undefined
              }))} />
            </div>
          </div>
        </Chapter>
      }
      if (chapter.id === 'battery') {
        const b = report.socialBattery
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="社交电量" question="你的回复意愿和能量曲线如何？" accent="people">
          <MetricGrid label="社交电量指标" tiles={[
            { label: '收到会话', value: formatNumber(b.inboundSessions), unit: '次', accent: 'quantity' },
            { label: '及时回复率', value: b.replyRate !== null ? formatPercent(b.replyRate) : '—', accent: 'people' },
            { label: '5分钟快回率', value: b.fastReplyRate !== null ? formatPercent(b.fastReplyRate) : '—', accent: 'time' },
            { label: '平均响应', value: b.avgReplyMs !== null ? formatDuration(b.avgReplyMs) : '—', accent: 'time' }
          ]} />
          <div className="extra-card-grid">
            <div className="extra-info-card">
              <span className="extra-info-card-kicker">电量最低月份</span>
              <span className="extra-info-card-value">{b.lowestBatteryMonth?.month ?? '样本不足'}</span>
              <p className="extra-info-card-note">{b.lowestBatteryMonth?.replyRate !== null && b.lowestBatteryMonth?.replyRate !== undefined ? `回复率 ${formatPercent(b.lowestBatteryMonth.replyRate)}` : '需当月收到至少 5 次开场会话'}</p>
            </div>
            <div className="extra-info-card">
              <span className="extra-info-card-kicker">电量最满月份</span>
              <span className="extra-info-card-value">{b.peakBatteryMonth?.month ?? '样本不足'}</span>
              <p className="extra-info-card-note">{b.peakBatteryMonth?.replyRate !== null && b.peakBatteryMonth?.replyRate !== undefined ? `回复率 ${formatPercent(b.peakBatteryMonth.replyRate)}` : '需当月收到至少 5 次开场会话'}</p>
            </div>
          </div>
          {b.unrepliedSessions > 0 && <p className="extra-cover-note">有 {formatNumber(b.unrepliedSessions)} 次 5 分钟对话窗内对方先开口但没有继续回复（已读不回 / 稍后回复）。</p>}
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="工作与生活，一页看完">
        {report.overview.totalMessages === 0 && <Missing>这段时间没有检测到消息记录。</Missing>}
        <SummaryIndex accountId={accountId} label="工作与生活边界总结" lines={workLifeSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
