import { queryOptions } from '@tanstack/react-query'
import type { ReportPeriod } from './report-period.ts'

export type CircleMemberPick = { conversationId: string; displayName: string }

/**
 * Where the 年度报告 page is: home cards, pickers, or any opened report.
 * Pickers keep their own `pickerPeriod` separate from the opened report's period.
 */
export type AnnualView =
  | { kind: 'home' }
  | { kind: 'annual'; period: ReportPeriod }
  | { kind: 'picker'; period: ReportPeriod }
  | { kind: 'dual'; period: ReportPeriod; conversationId: string; displayName: string; pickerPeriod: ReportPeriod }
  | { kind: 'group-picker'; period: ReportPeriod }
  | { kind: 'group-annual'; period: ReportPeriod; conversationId: string; displayName: string; pickerPeriod: ReportPeriod }
  | { kind: 'groups-annual'; period: ReportPeriod }
  | { kind: 'moments'; period: ReportPeriod }
  | { kind: 'media'; period: ReportPeriod }
  | { kind: 'ledger'; period: ReportPeriod }
  | { kind: 'worklife'; period: ReportPeriod }
  | { kind: 'chronicle'; period: ReportPeriod }
  | { kind: 'shares'; period: ReportPeriod }
  | { kind: 'circle-picker'; period: ReportPeriod }
  | { kind: 'circle'; period: ReportPeriod; members: readonly CircleMemberPick[]; pickerPeriod: ReportPeriod }

/** The view plus each card's own year choice (null until the user picks one). */
export type AnnualViewState = {
  view: AnnualView
  annualPeriod: ReportPeriod | null
  dualPeriod: ReportPeriod | null
  extraPeriod?: ReportPeriod | null
}

export const DEFAULT_ANNUAL_VIEW: AnnualViewState = { view: { kind: 'home' }, annualPeriod: null, dualPeriod: null }

/**
 * Remember the page for this account while the app is open, across page
 * unmounts, like 聊天分析's view. Never fetched: only the page writes it.
 */
export function annualViewStateOptions(accountId: string) {
  return queryOptions({
    queryKey: ['annual-view-state', accountId] as const,
    queryFn: () => DEFAULT_ANNUAL_VIEW,
    initialData: DEFAULT_ANNUAL_VIEW,
    enabled: false,
    staleTime: Infinity,
    gcTime: Infinity
  })
}

/** 关闭 / 返回: detail reports go back to their picker; pickers and account-wide reports go home. */
export function backView(view: AnnualView): AnnualView {
  if (view.kind === 'dual') return { kind: 'picker', period: view.pickerPeriod }
  if (view.kind === 'group-annual') return { kind: 'group-picker', period: view.pickerPeriod }
  if (view.kind === 'circle') return { kind: 'circle-picker', period: view.pickerPeriod }
  return { kind: 'home' }
}

/** The friend list opens one friend's report for the list's year. */
export function dualView(view: AnnualView, conversationId: string, displayName: string): AnnualView {
  return view.kind === 'picker' ? { kind: 'dual', period: view.period, pickerPeriod: view.period, conversationId, displayName } : view
}

/** The group list opens one group's annual report for the list's year. */
export function groupAnnualView(view: AnnualView, conversationId: string, displayName: string): AnnualView {
  return view.kind === 'group-picker' ? { kind: 'group-annual', period: view.period, pickerPeriod: view.period, conversationId, displayName } : view
}

/** The circle picker opens the comparison report for 2..=5 chosen friends. */
export function circleView(view: AnnualView, members: readonly CircleMemberPick[]): AnnualView {
  return view.kind === 'circle-picker' && members.length >= 2
    ? { kind: 'circle', period: view.period, pickerPeriod: view.period, members }
    : view
}

/** The year switcher inside a report or a picker changes only that view's period. */
export function withPeriod(view: AnnualView, period: ReportPeriod): AnnualView {
  return view.kind === 'home' ? view : { ...view, period }
}
