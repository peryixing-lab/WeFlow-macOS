import type { ReactNode } from 'react'
import {
  Briefcase, Camera, Compass, History, Images, LoaderCircle, MessageSquare, MessagesSquare, Sparkles, Users, Wallet
} from 'lucide-react'
import type { ReportYears } from '../hooks/use-report-years'
import { FIRST_REPORT_YEAR, generateLabel, type ReportPeriod } from '../report-period'
import { YearRibbon } from './YearRibbon'

const YEARS_LOADING = '正在查找有聊天记录的年份…'

export type ExtraCardTarget =
  | 'group-picker'
  | 'groups-annual'
  | 'moments'
  | 'media'
  | 'ledger'
  | 'worklife'
  | 'chronicle'
  | 'shares'
  | 'circle-picker'

/**
 * 年度报告 home: keeps the two primary private-chat panels plus categorized
 * cards for all 9 extended report types. Only one live region announces loading.
 */
export function AnnualHome({ years, annualPeriod, dualPeriod, extraPeriod, onAnnualPeriod, onDualPeriod, onExtraPeriod, onOpenAnnual, onOpenPicker, onOpenExtra }: {
  years: ReportYears
  annualPeriod: ReportPeriod
  dualPeriod: ReportPeriod
  extraPeriod: ReportPeriod
  onAnnualPeriod(period: ReportPeriod): void
  onDualPeriod(period: ReportPeriod): void
  onExtraPeriod(period: ReportPeriod): void
  onOpenAnnual(period: ReportPeriod): void
  onOpenPicker(period: ReportPeriod): void
  onOpenExtra(target: ExtraCardTarget, period: ReportPeriod): void
}) {
  return <div className="annual-home">
    <div className="annual-home-primary">
      <ReportSection id="annual-card-annual" title="总年度报告" description="回顾你和所有好友的私聊"
        period={<>
          <YearRibbon label="年度报告的时间范围" years={years.years} counts={years.counts} value={annualPeriod} onChange={onAnnualPeriod} />
          <YearsNote years={years} />
        </>}
        action={<button type="button" className="analytics-button is-primary annual-card-action" onClick={() => onOpenAnnual(annualPeriod)}>
          <Sparkles size={16} aria-hidden="true" />{generateLabel(annualPeriod)}
        </button>} />
      <ReportSection id="annual-card-dual" title="双人年度报告" description="选择一位好友，回顾你们的私聊"
        period={<>
          <YearRibbon label="双人报告的时间范围" years={years.years} counts={years.counts} value={dualPeriod} onChange={onDualPeriod} />
          <YearsNote years={years} />
        </>}
        action={<button type="button" className="analytics-button is-primary annual-card-action" onClick={() => onOpenPicker(dualPeriod)}>
          <Users size={16} aria-hidden="true" />选择好友
        </button>} />
    </div>

    <section className="annual-extra-section" aria-labelledby="annual-extra-heading">
      <div className="annual-extra-head">
        <div>
          <h2 id="annual-extra-heading">更多年度报告</h2>
          <p>群聊、朋友圈、多媒体、账单、工作生活边界与跨年全景报告，统一使用下方年份范围</p>
        </div>
        <YearRibbon label="专题报告的时间范围" years={years.years} counts={years.counts} value={extraPeriod} onChange={onExtraPeriod} />
      </div>

      <h3 className="annual-group-label">群聊与朋友圈</h3>
      <div className="annual-extra-grid">
        <CompactCard id="annual-card-group-single" icon={<MessageSquare size={18} aria-hidden="true" />}
          title="单群年度报告" description="龙王榜、深夜守群人、话题发起王、斗图王与集体复读金句"
          actionLabel="选择群聊" onClick={() => onOpenExtra('group-picker', extraPeriod)} />
        <CompactCard id="annual-card-groups-all" icon={<MessagesSquare size={18} aria-hidden="true" />}
          title="全群聊年度报告" description="盘点全部群聊版图、话痨与潜水榜及年度被 @ 统计"
          actionLabel="生成报告" onClick={() => onOpenExtra('groups-annual', extraPeriod)} />
        <CompactCard id="annual-card-moments" icon={<Camera size={18} aria-hidden="true" />}
          title="朋友圈年度报告" description="发圈节奏、最长断更、打卡地标、文案词云与点赞互动"
          actionLabel="生成报告" onClick={() => onOpenExtra('moments', extraPeriod)} />
      </div>

      <h3 className="annual-group-label">趣味与专题</h3>
      <div className="annual-extra-grid">
        <CompactCard id="annual-card-media" icon={<Images size={18} aria-hidden="true" />}
          title="表情包与多媒体" description="本命表情包墙、语音能量站、通话记录与图片视频记忆"
          actionLabel="生成报告" onClick={() => onOpenExtra('media', extraPeriod)} />
        <CompactCard id="annual-card-ledger" icon={<Wallet size={18} aria-hidden="true" />}
          title="年度人情账单" description="转账去重汇总、红包祝福语、节日高峰，默认支持隐私脱敏"
          actionLabel="生成报告" onClick={() => onOpenExtra('ledger', extraPeriod)} />
        <CompactCard id="annual-card-worklife" icon={<Briefcase size={18} aria-hidden="true" />}
          title="工作与生活边界" description="企微与工作时段占比、下班打扰榜、文件搬运量与社交电量"
          actionLabel="生成报告" onClick={() => onOpenExtra('worklife', extraPeriod)} />
      </div>

      <h3 className="annual-group-label">全景与多维视角</h3>
      <div className="annual-extra-grid">
        <CompactCard id="annual-card-chronicle" icon={<History size={18} aria-hidden="true" />}
          title="跨年编年史" description="自动覆盖全部历史年份，查看历年榜首交接与作息演进"
          actionLabel="覆盖全部年份" onClick={() => onOpenExtra('chronicle', 'all')} />
        <CompactCard id="annual-card-shares" icon={<Compass size={18} aria-hidden="true" />}
          title="分享与兴趣足迹" description="高频转发平台、常用小程序、位置坐标与年度拍一拍"
          actionLabel="生成报告" onClick={() => onOpenExtra('shares', extraPeriod)} />
        <CompactCard id="annual-card-circle" icon={<Users size={18} aria-hidden="true" />}
          title="小圈子对比报告" description="勾选 2–5 位重要好友，横向对比消息量、速度与共同热词"
          actionLabel="组建小圈子" onClick={() => onOpenExtra('circle-picker', extraPeriod)} />
      </div>
    </section>

    <p className="ui-visually-hidden" role="status">{years.status === 'loading' ? YEARS_LOADING : ''}</p>
  </div>
}

function ReportSection({ id, title, description, period, action }: {
  id: string
  title: string
  description: string
  period: ReactNode
  action: ReactNode
}) {
  return <section className="annual-report-option" aria-labelledby={id}>
    <header>
      <h2 id={id}>{title}</h2>
      <p>{description}</p>
    </header>
    <div className="annual-card-period">{period}</div>
    <div className="annual-card-actions">{action}</div>
  </section>
}

function CompactCard({ id, icon, title, description, actionLabel, onClick }: {
  id: string
  icon: ReactNode
  title: string
  description: string
  actionLabel: string
  onClick(): void
}) {
  return <section className="annual-extra-card" aria-labelledby={id}>
    <div className="annual-extra-card-head">
      <span className="annual-extra-symbol" aria-hidden="true">{icon}</span>
      <h4 id={id}>{title}</h4>
    </div>
    <p>{description}</p>
    <div className="annual-card-actions">
      <button type="button" className="analytics-button" onClick={onClick}>{actionLabel}</button>
    </div>
  </section>
}

/** The panel's note on the years; it is no live region, the home's single status line speaks for both panels. */
function YearsNote({ years }: { years: ReportYears }) {
  if (years.status === 'loading') return <p className="analytics-hint annual-years-note"><LoaderCircle className="spin" size={14} aria-hidden="true" />{YEARS_LOADING}</p>
  if (years.status === 'fallback') return <p className="analytics-hint annual-years-note">
    没能读取到有聊天记录的年份，先列出 {FIRST_REPORT_YEAR} 年至今的每一年。
    <button type="button" className="annual-link-button" onClick={years.retry}>重新查找</button>
  </p>
  if (years.status === 'canceled') return <p className="analytics-hint annual-years-note">
    已停止查找有聊天记录的年份。
    <button type="button" className="annual-link-button" onClick={years.retry}>重新查找</button>
  </p>
  if (!years.years.length) return <p className="analytics-hint annual-years-note">没有找到私聊记录。</p>
  return null
}
