/** Formats integer CNY cents, masking exact amounts by default for safe screenshots. */
export function formatMoney(cents: number, masked: boolean): string {
  if (masked) return '¥****'
  return `¥${(cents / 100).toLocaleString('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
}
