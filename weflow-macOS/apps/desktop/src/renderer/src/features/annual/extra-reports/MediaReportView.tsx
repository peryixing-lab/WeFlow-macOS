import type { WeFlowLiteMediaReport } from '../../../../../shared/aggregate-analysis'
import { useReportRun } from '../hooks/use-report-run'
import { mediaFolderName, mediaHeading, mediaTitle, NO_YEAR_COUNTS, type ReportPeriod } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { ReportPerson } from '../report-shell/ReportPerson'
import { dateLabel, formatDuration, formatNumber, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'overview', title: '多媒体总览' },
  { id: 'emojis', title: '本命表情包墙' },
  { id: 'voices', title: '语音能量站' },
  { id: 'calls', title: '音视频通话录' },
  { id: 'visuals', title: '图片与视频记忆' },
  { id: 'closing', title: '尾声' }
] as const

const formatBytes = (bytes: number): string => {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`
  return `${bytes} B`
}

export function mediaSummary(report: WeFlowLiteMediaReport): SummaryLine[] {
  const o = report.overview
  const lines: SummaryLine[] = [
    { label: '多媒体总量', value: withUnit(o.totalMedia, '条') },
    { label: '收发表情包', value: withUnit(o.emojis, '个') },
    { label: '语音总时长', value: formatDuration(report.voices.totalDurationMs) },
    { label: '音视频通话', value: withUnit(o.calls, '次') },
    { label: '图片与视频', value: `${formatNumber(o.images)} 张 · ${formatNumber(o.videos)} 段` }
  ]
  if (o.totalBytes > 0) lines.push({ label: '记录体积', value: formatBytes(o.totalBytes) })
  return lines
}

export function MediaReportView({ accountId, accountEpoch, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const run = useReportRun({ accountId, accountEpoch, scope: 'media', period })
  const report = run.phase === 'running' ? null : run.report
  const title = mediaTitle(period)
  const chapters = report ? (report.overview.totalMedia > 0 ? CHAPTERS : [CHAPTERS[0], CHAPTERS[6]]) : []

  return <ReportShell kind="media" heading={mediaHeading()} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={mediaFolderName(period)}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      if (chapter.id === 'cover') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="表情包与多媒体报告"
          question={period === 'all' ? '文字之外的画面与声音' : `${period} 年的画面与声音`}
          headline={<Figure value={formatNumber(report.overview.totalMedia)} unit="条" label="图片 · 表情 · 语音 · 视频 · 通话" />}
          lead={report.overview.totalMedia > 0
            ? `除了打字，你们还用 ${withUnit(report.overview.emojis, '个')}表情和 ${formatDuration(report.voices.totalDurationMs)}语音彼此回应。`
            : '这段时间没有可统计的多媒体消息。'} />
      }
      if (chapter.id === 'overview') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="多媒体总览" question="哪种表达方式最能代表你？">
          <MetricGrid label="多媒体分类汇总" tiles={[
            { label: '图片', value: formatNumber(report.overview.images), unit: '张', accent: 'quantity' },
            { label: '表情包', value: formatNumber(report.overview.emojis), unit: '个', accent: 'people' },
            { label: '语音', value: formatNumber(report.overview.voices), unit: '条', accent: 'time' },
            { label: '视频', value: formatNumber(report.overview.videos), unit: '段', accent: 'quantity' },
            { label: '音视频通话', value: formatNumber(report.overview.calls), unit: '次', accent: 'time' },
            ...(report.overview.totalBytes > 0 ? [{ label: '可统计体积', value: formatBytes(report.overview.totalBytes), accent: 'quantity' as const }] : [])
          ]} />
        </Chapter>
      }
      if (chapter.id === 'emojis') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="本命表情包墙" question="这一年你最离不开哪几张图？" accent="people"
          lead={`共收发 ${withUnit(report.emojis.total, '个')}表情，识别出 ${withUnit(report.emojis.distinctCount, '种')}不同表情。`}>
          {report.emojis.topEmojis.length > 0
            ? <div className="extra-emoji-grid" role="list" aria-label="高频表情包">
              {report.emojis.topEmojis.map((emo, idx) => <div key={emo.md5} className="extra-emoji-card" role="listitem">
                <div className="extra-emoji-frame">
                  {emo.previewDataUri
                    ? <img src={emo.previewDataUri} alt={`高频表情第 ${idx + 1} 名`} />
                    : <span className="extra-emoji-placeholder">#{idx + 1} 未缓存</span>}
                </div>
                <span className="extra-emoji-count">×{emo.count}</span>
                <span className="extra-emoji-meta">发 {emo.sent} · 收 {emo.received}</span>
              </div>)}
            </div>
            : <Missing>未统计到带 MD5 标识的表情包。</Missing>}
          <RankBars label="最爱斗图的好友" emptyText="暂无斗图排行。" items={report.emojis.topFriends.slice(0, 6).map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.total,
            valueText: withUnit(f.total, '个'),
            meta: `我发 ${f.sent} · TA发 ${f.received}`,
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      if (chapter.id === 'voices') {
        const v = report.voices
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="语音能量站" question="这一年一共说了多少小时语音？" accent="time"
          lead={v.longestVoice ? `最长的一条语音出现在 ${dateLabel(v.longestVoice.date)}，足足 ${formatDuration(v.longestVoice.durationMs)}。` : '暂无语音时长统计。'}>
          <MetricGrid label="语音数据" tiles={[
            { label: '语音总时长', value: formatDuration(v.totalDurationMs), accent: 'time' },
            { label: '我发出', value: formatNumber(v.sent), unit: '条', hint: formatDuration(v.sentDurationMs), accent: 'quantity' },
            { label: '我收到', value: formatNumber(v.received), unit: '条', hint: formatDuration(v.receivedDurationMs), accent: 'quantity' },
            { label: '50秒+长语音', value: formatNumber(v.longVoiceCount), unit: '条', accent: 'people' }
          ]} />
          <RankBars label="语音最多的好友" emptyText="暂无语音互动。" items={v.topFriends.slice(0, 6).map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.durationMs || f.count,
            valueText: f.durationMs > 0 ? formatDuration(f.durationMs) : withUnit(f.count, '条'),
            meta: `共 ${f.count} 条语音`,
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      if (chapter.id === 'calls') {
        const c = report.calls
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="音视频通话录" question="哪些声音值得直接拨通？" accent="time">
          <MetricGrid label="音视频通话汇总" tiles={[
            { label: '通话总数', value: formatNumber(c.total), unit: '次', accent: 'time' },
            { label: '我发起', value: formatNumber(c.sent), unit: '次', accent: 'quantity' },
            { label: '对方发起', value: formatNumber(c.received), unit: '次', accent: 'quantity' },
            { label: '深夜通话', value: formatNumber(c.nightCalls), unit: '次', accent: 'people' }
          ]} />
          <RankBars label="最常通话的好友" emptyText="暂无通话记录。" items={c.topFriends.slice(0, 6).map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.count,
            valueText: withUnit(f.count, '次'),
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      if (chapter.id === 'visuals') {
        const vis = report.visuals
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="图片与视频记忆" question="你把最多的风景发给了谁？">
          <MetricGrid label="图片与视频汇总" tiles={[
            { label: '我发图片', value: formatNumber(vis.imagesSent), unit: '张', accent: 'quantity' },
            { label: '收到图片', value: formatNumber(vis.imagesReceived), unit: '张', accent: 'quantity' },
            { label: '我发视频', value: formatNumber(vis.videosSent), unit: '段', accent: 'time' },
            { label: '收到视频', value: formatNumber(vis.videosReceived), unit: '段', accent: 'time' }
          ]} />
          <RankBars label="最常互发图视频的好友" emptyText="暂无图片视频往来。" items={vis.topFriends.slice(0, 6).map(f => ({
            key: f.conversationId,
            label: f.displayName || f.conversationId,
            value: f.images + f.videos,
            valueText: `${f.images + f.videos} 条`,
            meta: `图片 ${f.images} · 视频 ${f.videos}`,
            prefix: <ReportPerson accountId={accountId} username={f.conversationId} reportedName={f.displayName} size="xs" />
          }))} />
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="画面与声音，一页看完">
        {report.overview.totalMedia === 0 && <Missing>没有检测到多媒体消息。</Missing>}
        <SummaryIndex accountId={accountId} label="多媒体年度总结" lines={mediaSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
