import type { WeFlowLiteMomentsReport } from '../../../../../shared/aggregate-analysis'
import { postTypeRows } from '../annual-report/annual-chapters'
import { useReportRun } from '../hooks/use-report-run'
import { momentsFolderName, momentsHeading, momentsTitle, NO_YEAR_COUNTS, type ReportPeriod } from '../report-period'
import { Chapter, Figure, Missing } from '../report-shell/Chapter'
import { ReportPerson } from '../report-shell/ReportPerson'
import { dateRangeLabel, dateSpanLabel, formatNumber, formatPercent, ratio, unixDate, weekdayHourLabel, withUnit, type SummaryLine } from '../report-shell/report-format'
import { ReportRunStatus } from '../report-shell/ReportRunStatus'
import { ReportShell } from '../report-shell/ReportShell'
import { RhythmHeatmap } from '../report-shell/RhythmHeatmap'
import { SummaryIndex } from '../report-shell/SummaryIndex'
import { MetricGrid } from './shared/MetricGrid'
import { RankBars } from './shared/RankBars'
import './shared/extra-reports.css'

const CHAPTERS = [
  { id: 'cover', title: '封面' },
  { id: 'overview', title: '发圈概览' },
  { id: 'types', title: '内容形态与字数' },
  { id: 'rhythm', title: '作息与深夜' },
  { id: 'places', title: '地标与词云' },
  { id: 'interactions', title: '互动好友' },
  { id: 'closing', title: '尾声' }
] as const

export function momentsSummary(report: WeFlowLiteMomentsReport): SummaryLine[] {
  const lines: SummaryLine[] = []
  if (report.status !== 'ok') return [{ label: '朋友圈状态', value: '未读取到数据' }]
  lines.push({ label: '发布动态', value: withUnit(report.overview.totalPosts, '条') })
  lines.push({ label: '活跃天数', value: withUnit(report.overview.activeDays, '天') })
  lines.push({ label: '深夜动态', value: withUnit(report.overview.nightPosts, '条') })
  if (report.busiestMonth) lines.push({ label: '高产月份', value: `${report.busiestMonth.month} · ${withUnit(report.busiestMonth.posts, '条')}` })
  if (report.overview.longestGap) lines.push({ label: '最长断更', value: withUnit(report.overview.longestGap.days, '天') })
  if (report.interactions.available) lines.push({ label: '收到点赞', value: withUnit(report.interactions.likesReceived, '个') })
  return lines
}

export function MomentsReportView({ accountId, accountEpoch, period, years, onPeriodChange, onClose }: {
  accountId: string
  accountEpoch: number
  period: ReportPeriod
  years: readonly number[]
  onPeriodChange(period: ReportPeriod): void
  onClose(): void
}) {
  const run = useReportRun({ accountId, accountEpoch, scope: 'moments', period })
  const report = run.phase === 'running' ? null : run.report
  const title = momentsTitle(period)
  const hasPosts = report?.status === 'ok' && report.overview.totalPosts > 0
  const chapters = report ? (hasPosts ? CHAPTERS : [CHAPTERS[0], CHAPTERS[6]]) : []

  return <ReportShell kind="moments" heading={momentsHeading()} title={title} period={period} years={years}
    counts={NO_YEAR_COUNTS} onPeriodChange={onPeriodChange} onClose={onClose}
    onRegenerate={run.phase === 'upgrade' ? undefined : run.rerun}
    regenerating={run.phase === 'running' || run.phase === 'loading'}
    generatedAt={run.phase === 'ready' ? run.generatedAt : null}
    chapters={chapters} folderName={momentsFolderName(period)}
    status={<ReportRunStatus run={run} title={title} />}>
    {report && chapters.map((chapter, index) => {
      if (chapter.id === 'cover') {
        const firstDate = report.status === 'ok' ? unixDate(report.overview.firstPostUnixMs, report.utcOffsetMinutes) : null
        const lastDate = report.status === 'ok' ? unixDate(report.overview.lastPostUnixMs, report.utcOffsetMinutes) : null
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="朋友圈年度报告"
          question={period === 'all' ? '这些年发过的朋友圈' : `${period} 年发过的朋友圈`}
          headline={<Figure value={report.status === 'ok' ? formatNumber(report.overview.totalPosts) : '—'} unit={report.status === 'ok' ? '条' : undefined} label="本人发布的朋友圈动态" />}
          lead={report.status !== 'ok'
            ? '当前账号未检测到可读的 sns.db 朋友圈数据库。'
            : report.overview.totalPosts > 0
              ? `在 ${report.overview.activeDays} 天里分享了 ${formatNumber(report.overview.totalChars)} 字的生活片段。`
              : '这段时间没有发布过朋友圈动态。'}>
          {report.status === 'ok'
            ? <p className="extra-cover-note">
              {firstDate && lastDate
                ? `当前本地 sns.db 缓存覆盖 ${dateSpanLabel(firstDate, lastDate)}。Mac 微信仅保存本地浏览加载过的朋友圈，如需统计更早历史，请在微信「朋友圈 → 我的朋友圈」向下滚动加载后，点击右上角「重新生成」。`
                : 'Mac 微信本地 sns.db 仅保存曾浏览加载过的朋友圈缓存；可切换到「全部时间」，或在微信「朋友圈 → 我的朋友圈」向下滚动加载历史动态后，点击右上角「重新生成」。'}
            </p>
            : <p className="extra-cover-note">
              Mac 微信不会自动拉取历史朋友圈，sns.db 仅保存本地浏览过的动态缓存。请先在 Mac 微信打开「朋友圈 → 我的朋友圈」并向下滚动加载想要统计的历史时间段，再回到此处点击右上角「重新生成」（引擎会使用已保存的主密码自动派生 sns.db 密钥，无需再次关闭 SIP）。
            </p>}
        </Chapter>
      }
      if (chapter.id === 'overview') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="发圈概览" question="这一年，你的分享频率如何？">
          <MetricGrid label="发圈核心数据" tiles={[
            { label: '发布动态', value: formatNumber(report.overview.totalPosts), unit: '条', accent: 'quantity' },
            { label: '活跃天数', value: formatNumber(report.overview.activeDays), unit: '天', accent: 'time' },
            { label: '带定位动态', value: formatNumber(report.overview.withLocationPosts), unit: '条', accent: 'people' },
            { label: '最长断更', value: report.overview.longestGap ? formatNumber(report.overview.longestGap.days) : '0', unit: '天', hint: report.overview.longestGap ? dateRangeLabel(report.overview.longestGap.startDate, report.overview.longestGap.endDate) : undefined, accent: 'time' }
          ]} />
          <RankBars label="月度发圈分布" items={report.monthly.map(m => ({ key: m.month, label: m.month, value: m.posts, valueText: withUnit(m.posts, '条') }))} />
        </Chapter>
      }
      if (chapter.id === 'types') {
        const types = postTypeRows(report.postTypes)
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="内容形态与字数" question="你最喜欢用什么方式记录生活？">
          <MetricGrid label="文案字数统计" tiles={[
            { label: '总字数', value: formatNumber(report.overview.totalChars), unit: '字', accent: 'quantity' },
            { label: '平均每条', value: String(Math.round(report.overview.avgChars * 10) / 10), unit: '字', accent: 'quantity' }
          ]} />
          <RankBars label="朋友圈类型分布" items={types.map(t => ({
            key: t.label,
            label: t.label,
            value: t.value,
            valueText: `${withUnit(t.value, '条')} · ${formatPercent(ratio(t.value, report.overview.totalPosts))}`
          }))} />
          {report.highlights.longestPost && report.highlights.longestPost.snippet && <div className="extra-quote-box">
            <p className="extra-quote-text">「{report.highlights.longestPost.snippet}」</p>
            <p className="extra-quote-meta">年度最长文案 · {report.highlights.longestPost.date}</p>
          </div>}
        </Chapter>
      }
      if (chapter.id === 'rhythm') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="作息与深夜" question="你最常在什么时候发圈？" accent="time"
          lead={report.heatmap.peak ? `最爱在${weekdayHourLabel(report.heatmap.peak.weekday, report.heatmap.peak.hour)}发圈；深夜动态共 ${withUnit(report.overview.nightPosts, '条')}。` : '暂无时段分布。'}>
          <RhythmHeatmap counts={report.heatmap.weekdayHourCounts} title="发圈时间热力图" />
        </Chapter>
      }
      if (chapter.id === 'places') {
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="地标与词云" question="你的足迹和口头禅留下了什么？">
          <div className="extra-two-col">
            <div>
              <h3 className="extra-col-head">高频打卡地标</h3>
              <RankBars label="朋友圈地标排行" emptyText="这年发圈没有附带位置。" items={report.locations.map(l => ({
                key: l.label,
                label: l.label,
                value: l.count,
                valueText: withUnit(l.count, '次')
              }))} />
            </div>
            <div>
              <h3 className="extra-col-head">高频文案词句</h3>
              {report.phrases.length > 0
                ? <ul className="extra-phrase-cloud" aria-label="文案词云">
                  {report.phrases.slice(0, 14).map((p, idx) => <li key={p.text} className="extra-phrase-chip" data-tier={idx < 3 ? '1' : undefined}>
                    <span>{p.text}</span><small>×{p.count}</small>
                  </li>)}
                </ul>
                : <Missing>没有重复出现的文案短句。</Missing>}
            </div>
          </div>
        </Chapter>
      }
      if (chapter.id === 'interactions') {
        const inter = report.interactions
        return <Chapter key={chapter.id} id={chapter.id} index={index} title="互动好友" question="谁在默默关注你的生活？" accent="people">
          {!inter.available
            ? <Missing>当前微信 sns.db 缓存结构不包含可解析的点赞/评论明细表，仅展示你的发圈统计。</Missing>
            : <>
              <MetricGrid label="朋友圈互动概览" tiles={[
                { label: '收到点赞', value: formatNumber(inter.likesReceived), unit: '个', accent: 'people' },
                { label: '收到评论', value: formatNumber(inter.commentsReceived), unit: '条', accent: 'people' },
                { label: '我点出的赞', value: formatNumber(inter.likesGiven), unit: '个', accent: 'quantity' },
                { label: '我发出的评论', value: formatNumber(inter.commentsGiven), unit: '条', accent: 'quantity' }
              ]} />
              <div className="extra-two-col">
                <div>
                  <h3 className="extra-col-head">最常给我点赞</h3>
                  <RankBars label="点赞铁杆榜" emptyText="暂无点赞数据。" items={inter.topLikers.slice(0, 6).map(u => ({
                    key: u.username,
                    label: u.username,
                    value: u.count,
                    valueText: withUnit(u.count, '次'),
                    prefix: <ReportPerson accountId={accountId} username={u.username} size="xs" />
                  }))} />
                </div>
                <div>
                  <h3 className="extra-col-head">我最常赞的人</h3>
                  <RankBars label="我最常点赞的人" emptyText="暂无数据。" items={inter.topLikedAuthors.slice(0, 6).map(u => ({
                    key: u.username,
                    label: u.username,
                    value: u.count,
                    valueText: withUnit(u.count, '次'),
                    prefix: <ReportPerson accountId={accountId} username={u.username} size="xs" />
                  }))} />
                </div>
              </div>
            </>}
        </Chapter>
      }
      return <Chapter key={chapter.id} id={chapter.id} index={index} title="尾声" question="这一年的朋友圈，一页看完">
        {!hasPosts && <Missing>{report.status === 'ok' ? '这段时间没有发布朋友圈。' : '未读取到朋友圈数据库。'}</Missing>}
        <SummaryIndex accountId={accountId} label="朋友圈年度总结" lines={momentsSummary(report)} />
      </Chapter>
    })}
  </ReportShell>
}
