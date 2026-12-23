import { useMemo, useState } from 'react'
import { ArrowLeft, Check, Search, Users, X } from 'lucide-react'
import { useWorkspace } from '../../../app/workspace-context'
import { formatCount } from '../../../components/charts/chart-scale'
import { EmptyState } from '../../../components/ui/empty-state'
import { Select } from '../../../components/ui/select/Select'
import { TruncatedText } from '../../../components/ui/tooltip/TruncatedText'
import { ChatAvatar } from '../../../components/workspace/ChatAvatar'
import { useAggregateAnalysis } from '../../analytics/hooks/use-aggregate-analysis'
import { useAnalyticsPreferences } from '../../analytics/hooks/use-analytics-preferences'
import { useFriendSearch } from '../../analytics/hooks/use-friend-search'
import { AggregateProgressCard } from '../../analytics/components/aggregate/AggregateProgressCard'
import type { CircleMemberPick } from '../annual-view-state'
import { AnnualSettings } from '../home/AnnualSettings'
import { parsePeriod, periodLabel, periodRange, periodSelectOptions, periodValue, type ReportPeriod, type YearCounts } from '../report-period'
import { ReportProgress, ReportUpgradeState } from '../report-shell/ReportRunStatus'
import { filterPickerRows, pickerRows } from './friend-picker'
import '../report-shell/report-shell.css'
import './friend-picker.css'
import '../extra-reports/shared/extra-reports.css'

const MAX_CIRCLE = 5

/** Multi-select picker (2..=5 friends) for 多人关系对比报告（小圈子）. */
export function CirclePicker({ accountId, accountEpoch, period, years, counts, onPeriodChange, onBack, onSubmit }: {
  accountId: string
  accountEpoch: number
  period: ReportPeriod
  years: readonly number[]
  counts: YearCounts
  onPeriodChange(period: ReportPeriod): void
  onBack(): void
  onSubmit(members: readonly CircleMemberPick[]): void
}) {
  const { remoteConversations } = useWorkspace()
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<CircleMemberPick[]>([])
  const friendSearch = useFriendSearch({ accountId, accountEpoch, search })
  const preferences = useAnalyticsPreferences({ accountId, accountEpoch })
  const ready = !preferences.supported || preferences.query.isSuccess
  const analysis = useAggregateAnalysis({ accountId, accountEpoch, scope: 'private', range: periodRange(period), excludedIds: preferences.excludedIds, enabled: ready })
  const loaded = useMemo(() => new Map(remoteConversations.filter(item => item.accountId === accountId).map(item => [item.id, item])), [accountId, remoteConversations])
  const rows = useMemo(() => analysis.report && !analysis.stale ? pickerRows(analysis.report.topConversations, loaded) : [], [analysis.report, analysis.stale, loaded])
  const visible = useMemo(() => filterPickerRows(rows, friendSearch.needle, friendSearch.matches), [rows, friendSearch.needle, friendSearch.matches])
  const options = useMemo(() => periodSelectOptions(years, period, counts), [years, period, counts])

  const selectedIds = useMemo(() => new Set(selected.map(m => m.conversationId)), [selected])
  const toggle = (conversationId: string, displayName: string) => {
    setSelected(current => {
      if (current.some(item => item.conversationId === conversationId)) {
        return current.filter(item => item.conversationId !== conversationId)
      }
      if (current.length >= MAX_CIRCLE) return current
      return [...current, { conversationId, displayName }]
    })
  }

  return <div className="annual-picker">
    <div className="report-toolbar">
      <button type="button" className="analytics-button report-back" onClick={onBack}>
        <ArrowLeft size={14} aria-hidden="true" /><span className="report-back-label">返回</span>
      </button>
      <span className="report-toolbar-divider" aria-hidden="true" />
      <div className="report-toolbar-heading">
        <h1 className="report-toolbar-title">组建小圈子（2–5 位好友）</h1>
        <span className="report-toolbar-dot" aria-hidden="true">·</span>
        <Select variant="quiet" size="lg" label="切换年份" value={periodValue(period)} options={options}
          onChange={value => onPeriodChange(parsePeriod(value))} />
      </div>
      <div className="report-toolbar-actions"><AnnualSettings /></div>
    </div>
    <div className="annual-picker-body">
      <div className="extra-picker-selected">
        <div className="extra-picker-chips">
          {selected.length === 0
            ? <span className="analytics-hint">请从下方勾选 2 至 5 位好友进行横向对比</span>
            : selected.map(member => <span key={member.conversationId} className="extra-picker-chip">
              <span>{member.displayName}</span>
              <button type="button" aria-label={`移除 ${member.displayName}`} onClick={() => toggle(member.conversationId, member.displayName)}>
                <X size={12} aria-hidden="true" />
              </button>
            </span>)}
        </div>
        <button type="button" className="analytics-button is-primary" disabled={selected.length < 2} onClick={() => onSubmit(selected)}>
          <Users size={14} aria-hidden="true" />生成对比报告（{selected.length}/{MAX_CIRCLE}）
        </button>
      </div>
      <div className="annual-picker-search">
        <label className="analytics-search">
          <Search size={16} aria-hidden="true" />
          <input type="search" aria-label="搜索好友" placeholder="搜索好友（名称或微信号）" value={search} onChange={event => setSearch(event.target.value)} />
        </label>
        <span className="annual-picker-total" role="status">共 {formatCount(visible.length)} 位</span>
      </div>
      {!analysis.supported ? <ReportUpgradeState />
        : analysis.running ? <ReportProgress><AggregateProgressCard progress={analysis.progress} onCancel={analysis.cancel} /></ReportProgress>
        : !analysis.report ? <p className="analytics-hint" role="status">正在准备好友排行…</p>
        : !visible.length ? <EmptyState title={`${periodLabel(period)}没有匹配的私聊好友`} description="换个关键词或年份试试。" />
        : <div className="annual-picker-table">
          <div className="annual-picker-head" aria-hidden="true">
            <span>选择</span>
            <span>好友</span>
            <span className="annual-picker-head-count">{periodLabel(period)}消息数</span>
          </div>
          <div className="annual-picker-scroll">
            <ol className="annual-picker-list" aria-label="小圈子候选好友" style={{ position: 'static', height: 'auto' }}>
              {visible.slice(0, 120).map(row => {
                const checked = selectedIds.has(row.conversationId)
                const disabled = !checked && selected.length >= MAX_CIRCLE
                return <li key={row.conversationId} style={{ position: 'static', height: 58 }}>
                  <button type="button" className="annual-picker-row" disabled={disabled} aria-pressed={checked}
                    onClick={() => toggle(row.conversationId, row.name)}
                    aria-label={`${checked ? '取消选择' : '选择'} ${row.name}，${formatCount(row.messages)} 条消息`}>
                    <span className="extra-picker-check" data-checked={checked ? 'true' : undefined} aria-hidden="true">
                      {checked && <Check size={14} />}
                    </span>
                    <ChatAvatar className="annual-picker-avatar" accountId={accountId} username={row.conversationId} uri={row.avatarUri} name={row.name} />
                    <span className="annual-picker-copy"><TruncatedText as="strong" text={row.name} /><small>第 {row.rank} 名</small></span>
                    <span className="annual-picker-count"><strong>{formatCount(row.messages)} 条</strong><small>我发 {formatCount(row.sent)} · TA发 {formatCount(row.received)}</small></span>
                  </button>
                </li>
              })}
            </ol>
          </div>
        </div>}
    </div>
  </div>
}
