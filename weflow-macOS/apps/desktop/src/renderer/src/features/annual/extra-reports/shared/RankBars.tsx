import type { ReactNode } from 'react'
import { TruncatedText } from '../../../../components/ui/tooltip/TruncatedText'

export type RankBarItem = {
  key: string
  label: string
  value: number
  valueText: string
  meta?: string
  prefix?: ReactNode
  accent?: 'primary' | 'muted'
}

/** Accessible ranked horizontal bar list styled strictly with theme tokens. */
export function RankBars({ label, items, emptyText = '暂无可展示的数据。' }: {
  label: string
  items: readonly RankBarItem[]
  emptyText?: string
}) {
  if (!items.length) return <p className="report-missing">{emptyText}</p>
  const max = Math.max(1, ...items.map(item => item.value))
  return <ol className="extra-rank-list" aria-label={label}>
    {items.map((item, idx) => {
      const pct = Math.max(2, Math.min(100, Math.round((item.value / max) * 1000) / 10))
      return <li key={item.key} className="extra-rank-row">
        <span className="extra-rank-num" data-top={idx < 3 ? 'true' : undefined}>{idx + 1}</span>
        <div className="extra-rank-main">
          <div className="extra-rank-line">
            {item.prefix
              ? <span className="extra-rank-prefix">{item.prefix}</span>
              : <TruncatedText as="strong" className="extra-rank-label" text={item.label} />}
            <span className="extra-rank-value">{item.valueText}</span>
          </div>
          <div className="extra-rank-track" aria-hidden="true">
            <span className="extra-rank-fill" data-accent={item.accent ?? 'primary'} style={{ width: `${pct}%` }} />
          </div>
          {item.meta && <small className="extra-rank-meta">{item.meta}</small>}
        </div>
      </li>
    })}
  </ol>
}
