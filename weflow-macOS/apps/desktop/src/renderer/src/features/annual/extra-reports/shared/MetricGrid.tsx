import { StatTile, StatTiles } from '../../../../components/charts/StatTile'
import type { ReportTile } from '../../report-shell/report-format'

/** Renders a row of report stat tiles inside ReportShell chapters. */
export function MetricGrid({ label, tiles }: { label: string; tiles: readonly ReportTile[] }) {
  if (!tiles.length) return null
  return <StatTiles label={label}>
    {tiles.map(tile => <StatTile key={tile.label} label={tile.label} value={tile.value} unit={tile.unit} hint={tile.hint} accent={tile.accent} />)}
  </StatTiles>
}
