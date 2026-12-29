import React from 'react'
import { AlertTriangle, CheckCircle2, Info, Loader2 } from 'lucide-react'

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const s = severity.toLowerCase()
  const styles: Record<string, string> = {
    critical: 'bg-red-500/15 text-red-400 border-red-500/30',
    high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    low: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    informational: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  }
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-semibold uppercase tracking-wide border ${styles[s] || styles.informational}`}>
      {s}
    </span>
  )
}

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const s = status.toLowerCase()
  const styles: Record<string, string> = {
    open: 'bg-red-500/15 text-red-300 border-red-500/30',
    in_progress: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    pass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    fail: 'bg-red-500/15 text-red-300 border-red-500/30',
    not_evaluated: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    suppressed: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    false_positive: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    connected: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    completed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    completed_with_errors: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    running: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    pending: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    failed: 'bg-red-500/15 text-red-300 border-red-500/30',
    error: 'bg-red-500/15 text-red-300 border-red-500/30',
    dry_run: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    approved: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    executed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  }
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium capitalize border ${styles[s] || 'bg-slate-500/15 text-slate-300 border-slate-500/30'}`}>
      {s.replace(/_/g, ' ')}
    </span>
  )
}

export const DemoBadge: React.FC = () => (
  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider bg-cyan-500/15 text-cyan-300 border border-cyan-500/35">
    DEMO DATA
  </span>
)

export const LoadingState: React.FC<{ label?: string }> = ({ label = 'Loading security data...' }) => (
  <div className="flex flex-col items-center justify-center py-20 text-slate-400 gap-3">
    <Loader2 className="w-7 h-7 animate-spin text-cyan-400" />
    <p className="text-sm">{label}</p>
  </div>
)

export const ErrorBanner: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div className="flex items-start justify-between gap-3 rounded-xl border border-red-500/35 bg-red-500/10 px-4 py-3 text-sm text-red-200">
    <div className="flex items-start gap-2.5">
      <AlertTriangle className="w-4 h-4 mt-0.5 text-red-400 shrink-0" />
      <span>{message}</span>
    </div>
    {onRetry && (
      <button onClick={onRetry} className="text-xs font-medium text-red-300 hover:text-white underline shrink-0">
        Retry
      </button>
    )}
  </div>
)

export const ToastBanner: React.FC<{ type: 'success' | 'info' | 'error'; message: string; onClose: () => void }> = ({ type, message, onClose }) => {
  const styles =
    type === 'success'
      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
      : type === 'error'
      ? 'border-red-500/40 bg-red-500/15 text-red-200'
      : 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
  const Icon = type === 'success' ? CheckCircle2 : type === 'error' ? AlertTriangle : Info
  return (
    <div className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-sm ${styles}`}>
      <div className="flex items-center gap-2">
        <Icon className="w-4 h-4 shrink-0" />
        <span>{message}</span>
      </div>
      <button onClick={onClose} className="text-xs opacity-80 hover:opacity-100">Dismiss</button>
    </div>
  )
}

export const EmptyState: React.FC<{ title: string; description: string; action?: React.ReactNode }> = ({ title, description, action }) => (
  <div className="guardian-card p-10 text-center flex flex-col items-center gap-3">
    <p className="text-base font-semibold text-slate-200">{title}</p>
    <p className="text-sm text-slate-400 max-w-md">{description}</p>
    {action && <div className="mt-2">{action}</div>}
  </div>
)

export const ConfirmModal: React.FC<{
  open: boolean
  title: string
  description: string
  confirmLabel?: string
  danger?: boolean
  onCancel: () => void
  onConfirm: () => void
}> = ({ open, title, description, confirmLabel = 'Confirm', danger = false, onCancel, onConfirm }) => {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="guardian-card w-full max-w-md p-6 space-y-4">
        <h3 className="text-lg font-semibold text-white">{title}</h3>
        <p className="text-sm text-slate-300 leading-relaxed">{description}</p>
        <div className="flex justify-end gap-2 pt-2">
          <button onClick={onCancel} className="guardian-btn-secondary">Cancel</button>
          <button onClick={onConfirm} className={danger ? 'guardian-btn-danger' : 'guardian-btn-primary'}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}

export function formatDate(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' })
}
