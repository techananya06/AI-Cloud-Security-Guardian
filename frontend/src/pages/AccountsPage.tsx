import React, { useEffect, useState } from 'react'
import { CheckCircle2, Cloud, Play, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { CloudAccount } from '../types'
import { ConfirmModal, DemoBadge, ErrorBanner, formatDate, LoadingState, StatusBadge, ToastBanner } from '../components/UI'

export const AccountsPage: React.FC = () => {
  const { canMutate, isAdmin } = useAuth()
  const [accounts, setAccounts] = useState<CloudAccount[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [toast, setToast] = useState<{ type: 'success' | 'info' | 'error'; message: string } | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [isDemo, setIsDemo] = useState(true)
  const [name, setName] = useState('')
  const [roleArn, setRoleArn] = useState('')
  const [externalId, setExternalId] = useState('')
  const [regions, setRegions] = useState('us-east-1,us-west-2')
  const [submitting, setSubmitting] = useState(false)
  const [scanningId, setScanningId] = useState<string | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<CloudAccount | null>(null)

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const { data } = await api.get<CloudAccount[]>('/accounts')
      setAccounts(data)
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    setError('')
    try {
      const regionList = regions.split(',').map((r) => r.trim()).filter(Boolean)
      await api.post('/accounts/connect', {
        name,
        is_demo: isDemo,
        role_arn: isDemo ? undefined : roleArn,
        external_id: isDemo ? undefined : externalId || undefined,
        regions: regionList,
      })
      setShowForm(false)
      setName('')
      setRoleArn('')
      setExternalId('')
      setToast({ type: 'success', message: `Connected AWS account "${name}" successfully.` })
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const handleScan = async (accountId: string, accountName: string) => {
    setScanningId(accountId)
    setError('')
    try {
      const { data } = await api.post('/scans/start', { account_id: accountId })
      setToast({
        type: 'success',
        message: `Scan completed for ${accountName}: ${data.resources_scanned} resources, ${data.findings_total} findings, score ${data.security_score}/100.`,
      })
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setScanningId(null)
    }
  }

  const handleValidate = async (accountId: string) => {
    try {
      const { data } = await api.post(`/accounts/${accountId}/validate`)
      setToast({ type: data.valid ? 'success' : 'error', message: data.message })
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
    }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      await api.delete(`/accounts/${deleteTarget.id}`)
      setToast({ type: 'info', message: `Disconnected account "${deleteTarget.name}".` })
      setDeleteTarget(null)
      load()
    } catch (err) {
      setError(extractErrorMessage(err))
      setDeleteTarget(null)
    }
  }

  if (loading && accounts.length === 0) return <LoadingState label="Loading connected AWS accounts..." />

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">AWS Account Integration</h1>
          <p className="text-sm text-slate-400 mt-1">
            Connect AWS accounts via read-only cross-account IAM Roles and ExternalId. Never share root credentials or static keys.
          </p>
        </div>
        {canMutate && (
          <button onClick={() => setShowForm(!showForm)} className="guardian-btn-primary self-start">
            <Plus className="w-4 h-4" /> Connect AWS Account
          </button>
        )}
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {toast && <ToastBanner type={toast.type} message={toast.message} onClose={() => setToast(null)} />}

      {showForm && (
        <form onSubmit={handleConnect} className="guardian-card p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-navy-700 pb-3">
            <h2 className="text-base font-semibold text-white">Register Cloud Account</h2>
            <div className="flex gap-2">
              <button type="button" onClick={() => setIsDemo(true)} className={`px-3 py-1 rounded-md text-xs font-medium border ${isDemo ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-300' : 'bg-navy-900 border-navy-700 text-slate-400'}`}>
                Local Demo Mode
              </button>
              <button type="button" onClick={() => setIsDemo(false)} className={`px-3 py-1 rounded-md text-xs font-medium border ${!isDemo ? 'bg-blue-500/20 border-blue-500/40 text-blue-300' : 'bg-navy-900 border-navy-700 text-slate-400'}`}>
                Live Cross-Account IAM
              </button>
            </div>
          </div>

          <div className="grid md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Account Display Name</label>
              <input id="acc-name" className="guardian-input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="Staging AWS Environment" />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Regions (comma-separated)</label>
              <input id="acc-regions" className="guardian-input font-mono text-xs" value={regions} onChange={(e) => setRegions(e.target.value)} required placeholder="us-east-1,us-west-2,eu-west-1" />
            </div>
            {!isDemo && (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Cross-Account IAM Role ARN</label>
                  <input id="acc-rolearn" className="guardian-input font-mono text-xs" value={roleArn} onChange={(e) => setRoleArn(e.target.value)} required placeholder="arn:aws:iam::123456789012:role/AICloudSecurityGuardianReadOnlyRole" />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">ExternalId (optional; auto-generated if blank)</label>
                  <input id="acc-extid" className="guardian-input font-mono text-xs" value={externalId} onChange={(e) => setExternalId(e.target.value)} placeholder="guardian-unique-external-id" />
                </div>
              </>
            )}
          </div>

          {!isDemo && (
            <div className="rounded-lg bg-navy-900 border border-navy-700 p-3 text-xs text-slate-300 flex gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              <p>
                Deploy <code className="text-cyan-300">infrastructure/aws/cloudformation-role.yaml</code> with the least-privilege policy <code className="text-cyan-300">readonly-role-policy.json</code>. ExternalIds are encrypted at rest with Fernet and never returned by the API.
              </p>
            </div>
          )}

          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowForm(false)} className="guardian-btn-secondary">Cancel</button>
            <button type="submit" disabled={submitting} className="guardian-btn-primary">
              {submitting ? 'Connecting...' : 'Save & Validate Account'}
            </button>
          </div>
        </form>
      )}

      {/* Account Cards */}
      <div className="grid lg:grid-cols-2 gap-5">
        {accounts.map((acc) => (
          <div key={acc.id} className="guardian-card p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="w-10 h-10 rounded-lg bg-blue-500/15 border border-blue-500/30 flex items-center justify-center text-cyan-400 shrink-0">
                  <Cloud className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center flex-wrap gap-2">
                    <h3 className="text-base font-semibold text-white">{acc.name}</h3>
                    {acc.is_demo && <DemoBadge />}
                  </div>
                  <p className="text-xs font-mono text-slate-400 mt-0.5">Account ID: {acc.aws_account_id}</p>
                </div>
              </div>
              <StatusBadge status={acc.status} />
            </div>

            {acc.role_arn && (
              <p className="text-xs font-mono bg-navy-900 border border-navy-700/70 rounded-lg px-3 py-2 text-slate-300 break-all">
                {acc.role_arn}
              </p>
            )}

            <div className="grid grid-cols-3 gap-3 text-center">
              <div className="rounded-lg bg-navy-900/70 border border-navy-800 py-2">
                <p className="text-lg font-bold text-white">{acc.resource_count}</p>
                <p className="text-[11px] text-slate-400">Resources</p>
              </div>
              <div className="rounded-lg bg-navy-900/70 border border-navy-800 py-2">
                <p className="text-lg font-bold text-orange-400">{acc.open_findings_count}</p>
                <p className="text-[11px] text-slate-400">Open Findings</p>
              </div>
              <div className="rounded-lg bg-navy-900/70 border border-navy-800 py-2">
                <p className="text-lg font-bold text-cyan-300">{acc.regions.length}</p>
                <p className="text-[11px] text-slate-400">Regions</p>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {acc.regions.map((r) => (
                <span key={r.id} className="px-2 py-0.5 rounded bg-navy-800 border border-navy-700 text-[11px] font-mono text-slate-300">
                  {r.region_name}
                </span>
              ))}
              {acc.read_only && (
                <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-[11px] text-emerald-300 flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" /> Read-only
                </span>
              )}
            </div>

            <p className="text-xs text-slate-400">
              {acc.status_message || 'Connected'} · Last scan: {formatDate(acc.last_scanned_at)}
            </p>

            <div className="flex flex-wrap gap-2 pt-2 border-t border-navy-700/70">
              {canMutate && (
                <>
                  <button
                    onClick={() => handleScan(acc.id, acc.name)}
                    disabled={scanningId === acc.id}
                    className="guardian-btn-primary text-xs px-3 py-1.5"
                  >
                    {scanningId === acc.id ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                    {scanningId === acc.id ? 'Scanning...' : 'Run Security Scan'}
                  </button>
                  <button onClick={() => handleValidate(acc.id)} className="guardian-btn-secondary text-xs px-3 py-1.5">
                    Validate Connection
                  </button>
                </>
              )}
              {isAdmin && (
                <button onClick={() => setDeleteTarget(acc)} className="guardian-btn-danger text-xs px-3 py-1.5 ml-auto">
                  <Trash2 className="w-3.5 h-3.5" /> Disconnect
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      <ConfirmModal
        open={!!deleteTarget}
        title="Disconnect AWS Account?"
        description={`This removes "${deleteTarget?.name}" (${deleteTarget?.aws_account_id}) along with its inventory, scans, and findings from your organization database. It does not modify any AWS resources.`}
        confirmLabel="Disconnect Account"
        danger
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
      />
    </div>
  )
}
