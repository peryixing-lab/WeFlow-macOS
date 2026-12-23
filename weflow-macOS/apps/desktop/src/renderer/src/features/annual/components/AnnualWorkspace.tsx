import { useCallback } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Presence } from '../../../components/ui/motion'
import { ConnectAccountButton } from '../../../components/workspace/ConnectAccountButton'
import { EmptyState } from '../../../components/ui/empty-state'
import { Masthead } from '../../../components/ui/masthead'
import { AnnualReportView } from '../annual-report/AnnualReportView'
import {
  annualViewStateOptions, backView, circleView, DEFAULT_ANNUAL_VIEW, dualView, groupAnnualView, withPeriod, type AnnualViewState
} from '../annual-view-state'
import { DualReportView } from '../dual-report/DualReportView'
import { ChronicleReportView } from '../extra-reports/ChronicleReportView'
import { CircleReportView } from '../extra-reports/CircleReportView'
import { GroupAnnualReportView } from '../extra-reports/GroupAnnualReportView'
import { GroupsAnnualReportView } from '../extra-reports/GroupsAnnualReportView'
import { LedgerReportView } from '../extra-reports/LedgerReportView'
import { MediaReportView } from '../extra-reports/MediaReportView'
import { MomentsReportView } from '../extra-reports/MomentsReportView'
import { SharesReportView } from '../extra-reports/SharesReportView'
import { WorkLifeReportView } from '../extra-reports/WorkLifeReportView'
import { AnnualHome, type ExtraCardTarget } from '../home/AnnualHome'
import { AnnualSettings } from '../home/AnnualSettings'
import { useReportYears } from '../hooks/use-report-years'
import { CirclePicker } from '../picker/CirclePicker'
import { FriendPicker } from '../picker/FriendPicker'
import { GroupPicker } from '../picker/GroupPicker'
import { effectivePeriod, type ReportPeriod } from '../report-period'
import { ReportUpgradeState } from '../report-shell/ReportRunStatus'

const aggregateSupported = () => {
  const api = window.weflowLite.analysis?.aggregate
  return typeof api?.start === 'function' && typeof api.watch === 'function' && typeof api.cancel === 'function'
}

/**
 * One account's 年度报告 workspace: home cards, pickers, and every report
 * overlay. Where the user is and each card's period persist per account session.
 */
export function AnnualWorkspace({ accountId, accountEpoch }: { accountId: string; accountEpoch: number }) {
  const client = useQueryClient()
  const options = annualViewStateOptions(accountId)
  const { data: state } = useQuery(options)
  const update = useCallback((change: (current: AnnualViewState) => AnnualViewState) => {
    client.setQueryData<AnnualViewState>(annualViewStateOptions(accountId).queryKey, current => change(current ?? DEFAULT_ANNUAL_VIEW))
  }, [client, accountId])
  const years = useReportYears({ accountId, accountEpoch })
  if (!accountId || !aggregateSupported()) return <>
    <AnnualHeader />
    {!accountId
      ? <EmptyState title="请先连接账号" action={<ConnectAccountButton />} description="连接微信账号后即可生成年度报告和双人报告。" />
      : <ReportUpgradeState />}
  </>
  const { view } = state
  const setPeriod = (period: ReportPeriod) => update(current => ({ ...current, view: withPeriod(current.view, period) }))
  const back = () => update(current => ({ ...current, view: backView(current.view) }))
  const annualPeriod = effectivePeriod(state.annualPeriod, years.years)
  const dualPeriod = effectivePeriod(state.dualPeriod, years.years)
  const extraPeriod = effectivePeriod(state.extraPeriod ?? null, years.years)
  const openExtra = (target: ExtraCardTarget, period: ReportPeriod) => update(current => ({
    ...current,
    ...(target !== 'chronicle' ? { extraPeriod: period } : {}),
    view: { kind: target, period }
  }))

  const pickerPeriod = view.kind === 'picker' ? view.period : view.kind === 'dual' ? view.pickerPeriod : null
  const groupPickerPeriod = view.kind === 'group-picker' ? view.period : view.kind === 'group-annual' ? view.pickerPeriod : null
  const circlePickerPeriod = view.kind === 'circle-picker' ? view.period : view.kind === 'circle' ? view.pickerPeriod : null

  return <>
    {pickerPeriod !== null
      ? <FriendPicker accountId={accountId} accountEpoch={accountEpoch} period={pickerPeriod} years={years.years}
        counts={years.counts} onPeriodChange={setPeriod} onBack={back}
        onPick={(conversationId, displayName) => update(current => ({ ...current, view: dualView(current.view, conversationId, displayName) }))} />
      : groupPickerPeriod !== null
      ? <GroupPicker accountId={accountId} period={groupPickerPeriod} years={years.years}
        counts={years.counts} onPeriodChange={setPeriod} onBack={back}
        onPick={(conversationId, displayName) => update(current => ({ ...current, view: groupAnnualView(current.view, conversationId, displayName) }))} />
      : circlePickerPeriod !== null
      ? <CirclePicker accountId={accountId} accountEpoch={accountEpoch} period={circlePickerPeriod} years={years.years}
        counts={years.counts} onPeriodChange={setPeriod} onBack={back}
        onSubmit={members => update(current => ({ ...current, view: circleView(current.view, members) }))} />
      : <>
        <AnnualHeader />
        <div className="annual-scroll annual-home-page">
          <AnnualHome years={years} annualPeriod={annualPeriod} dualPeriod={dualPeriod} extraPeriod={extraPeriod}
            onAnnualPeriod={period => update(current => ({ ...current, annualPeriod: period }))}
            onDualPeriod={period => update(current => ({ ...current, dualPeriod: period }))}
            onExtraPeriod={period => update(current => ({ ...current, extraPeriod: period }))}
            onOpenAnnual={period => update(current => ({ ...current, annualPeriod: period, view: { kind: 'annual', period } }))}
            onOpenPicker={period => update(current => ({ ...current, dualPeriod: period, view: { kind: 'picker', period } }))}
            onOpenExtra={openExtra} />
        </div>
      </>}
    <Presence>{view.kind === 'annual' && <AnnualReportView accountId={accountId} accountEpoch={accountEpoch} period={view.period} years={years.years} onOpenExtra={target => openExtra(target, view.period)}
      counts={years.counts} onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'dual' && <DualReportView key={view.conversationId} accountId={accountId} accountEpoch={accountEpoch}
      conversationId={view.conversationId} displayName={view.displayName} period={view.period} years={years.years}
      onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'group-annual' && <GroupAnnualReportView key={view.conversationId} accountId={accountId} accountEpoch={accountEpoch}
      conversationId={view.conversationId} displayName={view.displayName} period={view.period} years={years.years}
      onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'groups-annual' && <GroupsAnnualReportView accountId={accountId} accountEpoch={accountEpoch}
      period={view.period} years={years.years} onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'moments' && <MomentsReportView accountId={accountId} accountEpoch={accountEpoch}
      period={view.period} years={years.years} onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'media' && <MediaReportView accountId={accountId} accountEpoch={accountEpoch}
      period={view.period} years={years.years} onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'ledger' && <LedgerReportView accountId={accountId} accountEpoch={accountEpoch}
      period={view.period} years={years.years} onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'worklife' && <WorkLifeReportView accountId={accountId} accountEpoch={accountEpoch}
      period={view.period} years={years.years} onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'chronicle' && <ChronicleReportView accountId={accountId} accountEpoch={accountEpoch}
      years={years.years} onClose={back} />}</Presence>
    <Presence>{view.kind === 'shares' && <SharesReportView accountId={accountId} accountEpoch={accountEpoch}
      period={view.period} years={years.years} onPeriodChange={setPeriod} onClose={back} />}</Presence>
    <Presence>{view.kind === 'circle' && <CircleReportView key={view.members.map(m => m.conversationId).join(',')}
      accountId={accountId} accountEpoch={accountEpoch} members={view.members} period={view.period} years={years.years}
      onPeriodChange={setPeriod} onClose={back} />}</Presence>
  </>
}

function AnnualHeader() {
  return <Masthead title="年度报告" actions={<AnnualSettings />} />
}
