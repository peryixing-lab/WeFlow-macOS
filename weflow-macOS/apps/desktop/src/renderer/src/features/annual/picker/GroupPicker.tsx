import { useMemo, useState } from 'react'
import { ArrowLeft, ArrowRight, Search } from 'lucide-react'
import { useWorkspace } from '../../../app/workspace-context'
import { EmptyState } from '../../../components/ui/empty-state'
import { Select } from '../../../components/ui/select/Select'
import { TruncatedText } from '../../../components/ui/tooltip/TruncatedText'
import { ChatAvatar } from '../../../components/workspace/ChatAvatar'
import { AnnualSettings } from '../home/AnnualSettings'
import { parsePeriod, periodSelectOptions, periodValue, type ReportPeriod, type YearCounts } from '../report-period'
import '../report-shell/report-shell.css'
import './friend-picker.css'

/** Group picker for 单群年度报告: lists every group chat in the connected account. */
export function GroupPicker({ accountId, period, years, counts, onPeriodChange, onBack, onPick }: {
  accountId: string
  period: ReportPeriod
  years: readonly number[]
  counts: YearCounts
  onPeriodChange(period: ReportPeriod): void
  onBack(): void
  onPick(conversationId: string, name: string): void
}) {
  const { remoteConversations } = useWorkspace()
  const [search, setSearch] = useState('')
  const groups = useMemo(() => {
    const list = remoteConversations.filter(item =>
      item.accountId === accountId && (item.kind === 'group' || item.id.endsWith('@chatroom') || item.id.endsWith('@im.chatroom'))
    )
    const needle = search.trim().toLowerCase()
    if (!needle) return list
    return list.filter(item =>
      (item.name || '').toLowerCase().includes(needle) || item.id.toLowerCase().includes(needle)
    )
  }, [accountId, remoteConversations, search])
  const options = useMemo(() => periodSelectOptions(years, period, counts), [years, period, counts])

  return <div className="annual-picker">
    <div className="report-toolbar">
      <button type="button" className="analytics-button report-back" onClick={onBack}>
        <ArrowLeft size={14} aria-hidden="true" /><span className="report-back-label">返回</span>
      </button>
      <span className="report-toolbar-divider" aria-hidden="true" />
      <div className="report-toolbar-heading">
        <h1 className="report-toolbar-title">选择群聊</h1>
        <span className="report-toolbar-dot" aria-hidden="true">·</span>
        <Select variant="quiet" size="lg" label="切换年份" value={periodValue(period)} options={options}
          onChange={value => onPeriodChange(parsePeriod(value))} />
      </div>
      <div className="report-toolbar-actions"><AnnualSettings /></div>
    </div>
    <div className="annual-picker-body">
      <div className="annual-picker-search">
        <label className="analytics-search">
          <Search size={16} aria-hidden="true" />
          <input type="search" aria-label="搜索群聊" placeholder="搜索群聊名称或群 ID" value={search} onChange={event => setSearch(event.target.value)} />
        </label>
        <span className="annual-picker-total" role="status">共 {groups.length.toLocaleString('zh-CN')} 个群聊</span>
      </div>
      {groups.length === 0
        ? <EmptyState title={search.trim() ? '没有匹配的群聊' : '没有找到群聊会话'} description={search.trim() ? '换个关键词试试。' : '同步会话列表后再试。'} />
        : <div className="annual-picker-table">
          <div className="annual-picker-head" aria-hidden="true">
            <span>序号</span>
            <span>群聊</span>
            <span className="annual-picker-head-count">操作</span>
          </div>
          <div className="annual-picker-scroll">
            <ol className="annual-picker-list" aria-label="群聊列表" style={{ position: 'static', height: 'auto' }}>
              {groups.map((group, index) => {
                const name = group.name || group.id
                return <li key={group.id} style={{ position: 'static', height: 58 }}>
                  <button type="button" className="annual-picker-row" onClick={() => onPick(group.id, name)}
                    aria-label={`选择群聊 ${name}，生成群聊年度报告`}>
                    <span className="annual-picker-rank" data-top={index < 3 ? 'true' : undefined} aria-hidden="true">{index + 1}</span>
                    <ChatAvatar className="annual-picker-avatar" accountId={accountId} username={group.id} uri={group.avatarUri} name={name} />
                    <span className="annual-picker-copy"><TruncatedText as="strong" text={name} /><small>{group.id}</small></span>
                    <span className="annual-picker-count"><strong>生成报告</strong></span>
                    <ArrowRight className="annual-picker-arrow" size={14} aria-hidden="true" />
                  </button>
                </li>
              })}
            </ol>
          </div>
        </div>}
    </div>
  </div>
}
