import React, { useEffect, useState } from 'react'
import { CheckCircle2, Play, ShieldAlert, Wrench } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { RemediationAction } from '../types'
import { ConfirmModal, DemoBadge, ErrorBanner, formatDate, LoadingState, SeverityBadge, StatusBadge, ToastBanner } from '../components/UI'

export const RemediationPage: React.FC = () => {
  const { canMutate, isAdmin } = useAuth()
  const [actions, setActions] = useState<RemediationAction[]>([])
  const [eligible, setEligible] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [toast, setToast] = useState<{ type: 'success' | 'info' | 'error'; message: string } | null>(null)
  const [execTarget, setExecTarget] = useState<RemediationAction | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const { data } = await api.get('/remediation')
      setActions(data.actions || [])
      setEligible(data.eligible_findings || [])
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const handleDryRun = async (findingId: string) => {
    setBusyId(findingId)
    setError('')
    try {
      await api.post('/remediation/dry-run', { finding_id: findingId })
      setToast({ type: 'info', message: 'Dry-run plan generated with before/after configuration diff. Requires Admin approval before execution.' })
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setBusyId(null)
    }
  }

  const handleApprove = async (remediationId: string) => {
    setBusyId(remediationId)
    setError('')
    try {
      await api.post('/remediation/approve', { remediation_id: remediationId, approval_note: 'Approved via Remediation Center' })
      setToast({ type: 'success', message: 'Remediation approved. You may now execute it with explicit confirmation.' })
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setBusyId(null)
    }
  }

  const handleExecute = async () => {
    if (!execTarget) return
    setBusyId(execTarget.id)
    setError('')
    try {
      const { data } = await api.post('/remediation/execute', {
        remediation_id: execTarget.id,
        confirm_execution: true,
      })
      setToast({
        type: data.verified_resolved ? 'success' : 'error',
        message: data.execution_log || 'Remediation execution completed.',
      })
      setExecTarget(null)
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
      setExecTarget(null)
    } finally {
      setBusyId(null)
    }
  }

  if (loading && actions.length === 0 && eligible.length === 0) return <LoadingState />

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <Wrench className="w-6 h-6 text-cyan-400" /> Remediation Center
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Scanning is read-only by default. Automated remediation requires dry-run preview, preconditions, explicit Admin approval, and post-fix verification.
        </p>
      </div>

      <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200">
        <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
        <p>
          Only pre-approved, allow-listed Python handlers run. AI-generated text is never executed as shell commands. Live AWS mutations require <code className="text-white">ENABLE_LIVE_REMEDIATION=true</code> and scoped IAM permissions.
        </p>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {toast && <ToastBanner type={toast.type} message={toast.message} onClose={() => setToast(null)} />}

      {/* Eligible findings */}
      <div className="guardian-card p-5 space-y-3">
        <h2 className="text-sm font-semibold text-white">Open Findings Eligible for Guided Remediation ({eligible.length})</h2>
        {eligible.length === 0 ? (
          <p className="text-xs text-slate-400 py-4">No open findings currently match allow-listed remediation handlers.</p>
        ) : (
          <div className="space-y-2">
            {eligible.map((f) => (
              <div key={f.id} className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg bg-navy-900/70 border border-navy-700/70">
                <div className="min-w-0">
                  <div className="flex items-center flex-wrap gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="text-sm font-medium text-white">{f.title}</span>
                    {f.is_demo && <DemoBadge />}
                  </div>
                  <p className="text-[11px] font-mono text-slate-400 mt-1">
                    {f.rule_id} · action: <span className="text-cyan-300">{f.action_type}</span> · {f.region}
                  </p>
                </div>
                {canMutate && (
                  <button
                    onClick={() => handleDryRun(f.id)}
                    disabled={busyId === f.id}
                    className="guardian-btn-secondary text-xs px-3 py-1.5"
                  >
                    {busyId === f.id ? 'Creating...' : 'Create Dry-Run Plan'}
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Remediation workflow list */}
      <div className="space-y-4">
        <h2 className="text-sm font-semibold text-white">Remediation Action History & Approvals ({actions.length})</h2>
        {actions.map((a) => (
          <div key={a.id} className="guardian-card p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center flex-wrap gap-2">
                  <StatusBadge status={a.status} />
                  <span className="font-mono text-xs text-cyan-300">{a.action_type}</span>
                  {a.is_demo && <DemoBadge />}
                  {a.verified_resolved && (
                    <span className="inline-flex items-center gap-1 text-xs text-emerald-400 font-medium">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Verified Resolved
                    </span>
                  )}
                </div>
                <h3 className="text-base font-semibold text-white mt-1.5">{a.finding_title}</h3>
                <p className="text-xs text-slate-400 mt-0.5">Resource: {a.resource_name} · Created {formatDate(a.created_at)}</p>
              </div>
              <div className="flex gap-2">
                {isAdmin && a.status === 'dry_run' && (
                  <button onClick={() => handleApprove(a.id)} disabled={busyId === a.id} className="guardian-btn-secondary text-xs px-3 py-1.5">
                    Approve Plan
                  </button>
                )}
                {isAdmin && a.status === 'approved' && (
                  <button onClick={() => setExecTarget(a)} disabled={busyId === a.id} className="guardian-btn-primary text-xs px-3 py-1.5">
                    <Play className="w-3.5 h-3.5" /> Execute Remediation
                  </button>
                )}
              </div>
            </div>

            <p className="text-xs text-slate-300 bg-navy-900/60 border border-navy-800 rounded-lg p-3">
              <strong className="text-slate-100">Expected Impact:</strong> {a.expected_impact}
            </p>

            <div className="grid md:grid-cols-2 gap-3 text-xs">
              <div>
                <p className="text-red-300 font-semibold mb-1">Before Configuration</p>
                <pre className="font-mono bg-navy-950 border border-red-500/20 rounded-lg p-3 overflow-x-auto text-slate-300 max-h-48">
                  {JSON.stringify(a.before_config, null, 2)}
                </pre>
              </div>
              <div>
                <p className="text-emerald-300 font-semibold mb-1">After Configuration</p>
                <pre className="font-mono bg-navy-950 border border-emerald-500/20 rounded-lg p-3 overflow-x-auto text-emerald-200 max-h-48">
                  {JSON.stringify(a.after_config, null, 2)}
                </pre>
              </div>
            </div>

            {a.preconditions.length > 0 && (
              <div className="text-xs text-slate-400">
                <span className="font-semibold text-slate-300">Preconditions: </span>
                {a.preconditions.join(' • ')}
              </div>
            )}

            {a.execution_log && (
              <div className="text-xs font-mono bg-navy-950 border border-navy-700 rounded-lg p-3 text-cyan-200">
                {a.execution_log}
              </div>
            )}
          </div>
        ))}
      </div>

      <ConfirmModal
        open={!!execTarget}
        title="Execute Approved Remediation?"
        description={`Confirm execution of "${execTarget?.action_type}" on "${execTarget?.resource_name}". ${
          execTarget?.is_demo
            ? 'This targets a simulated DEMO DATA resource and verifies resolution deterministically.'
            : 'This will invoke the scoped AWS API mutation and record an immutable audit log.'
        }`}
        confirmLabel="Confirm & Execute"
        onCancel={() => setExecTarget(null)}
        onConfirm={handleExecute}
      />
    </div>
  )
}
