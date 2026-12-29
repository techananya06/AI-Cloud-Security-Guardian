import React, { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, Bot, ExternalLink, Loader2, Wrench } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { AIAnalysis, SecurityFinding } from '../types'
import { DemoBadge, ErrorBanner, formatDate, LoadingState, SeverityBadge, StatusBadge, ToastBanner } from '../components/UI'

export const FindingDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { canMutate } = useAuth()

  const [finding, setFinding] = useState<SecurityFinding | null>(null)
  const [resourceCfg, setResourceCfg] = useState<Record<string, any>>({})
  const [aiAnalyses, setAiAnalyses] = useState<AIAnalysis[]>([])
  const [analyzing, setAnalyzing] = useState(false)
  const [creatingDryRun, setCreatingDryRun] = useState(false)
  const [updatingStatus, setUpdatingStatus] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [toast, setToast] = useState<{ type: 'success' | 'info' | 'error'; message: string } | null>(null)

  const load = async () => {
    if (!id) return
    setLoading(true)
    setError('')
    try {
      const { data } = await api.get(`/findings/${id}`)
      setFinding(data.finding)
      setResourceCfg(data.resource_configuration || {})
      setAiAnalyses(data.ai_analyses || [])
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [id])

  const handleAnalyze = async () => {
    if (!finding) return
    setAnalyzing(true)
    setError('')
    try {
      const { data } = await api.post('/ai/analyze', { finding_id: finding.id })
      setAiAnalyses((prev) => [data, ...prev])
      setToast({
        type: 'success',
        message: `Explanation generated via ${data.provider === 'gemini' ? 'Gemini API' : 'deterministic rule-grounded fallback'}.`,
      })
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setAnalyzing(false)
    }
  }

  const handleStatusChange = async (newStatus: string) => {
    if (!finding) return
    setUpdatingStatus(true)
    try {
      const { data } = await api.patch(`/findings/${finding.id}/status`, { status: newStatus })
      setFinding(data)
      setToast({ type: 'success', message: `Finding status updated to "${newStatus.replace(/_/g, ' ')}".` })
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setUpdatingStatus(false)
    }
  }

  const handleDryRun = async () => {
    if (!finding) return
    setCreatingDryRun(true)
    setError('')
    try {
      await api.post('/remediation/dry-run', { finding_id: finding.id })
      navigate('/remediation')
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setCreatingDryRun(false)
    }
  }

  if (loading) return <LoadingState />
  if (!finding) return <ErrorBanner message={error || 'Finding not found.'} />

  const latestAI = aiAnalyses[0]

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link to="/findings" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-cyan-300">
          <ArrowLeft className="w-4 h-4" /> Back to Findings
        </Link>
        <div className="flex flex-wrap gap-2">
          <button onClick={handleAnalyze} disabled={analyzing} className="guardian-btn-primary">
            {analyzing ? <Loader2 className="w-4 h-4 animate-spin" /> : <Bot className="w-4 h-4" />}
            {analyzing ? 'Analyzing...' : 'Analyze with AI'}
          </button>
          {canMutate && finding.remediation_supported && finding.status !== 'resolved' && (
            <button onClick={handleDryRun} disabled={creatingDryRun} className="guardian-btn-secondary">
              <Wrench className="w-4 h-4 text-cyan-400" />
              {creatingDryRun ? 'Preparing...' : 'Plan Remediation Dry-Run'}
            </button>
          )}
        </div>
      </div>

      {error && <ErrorBanner message={error} />}
      {toast && <ToastBanner type={toast.type} message={toast.message} onClose={() => setToast(null)} />}

      {/* Header card */}
      <div className="guardian-card p-6 space-y-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <SeverityBadge severity={finding.severity} />
          <StatusBadge status={finding.status} />
          <span className="font-mono text-xs px-2 py-0.5 rounded bg-navy-900 border border-navy-700 text-cyan-300">
            {finding.rule_id}
          </span>
          {finding.is_demo && <DemoBadge />}
          <span className="ml-auto text-sm font-bold text-white">
            Risk Score: <span className="text-red-400">{finding.risk_score}</span>/100
          </span>
        </div>

        <h1 className="text-xl sm:text-2xl font-bold text-white">{finding.title}</h1>
        <p className="text-sm text-slate-300 leading-relaxed">{finding.description}</p>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-navy-700 text-xs">
          <div>
            <p className="text-slate-500">Resource</p>
            <p className="text-slate-200 font-medium mt-0.5 break-all">{finding.resource_name}</p>
          </div>
          <div>
            <p className="text-slate-500">Account / Region</p>
            <p className="text-slate-200 font-medium mt-0.5">{finding.account_name} · {finding.region}</p>
          </div>
          <div>
            <p className="text-slate-500">Exposure / Category</p>
            <p className="text-slate-200 font-medium mt-0.5 capitalize">{finding.resource_exposure} · {finding.risk_category}</p>
          </div>
          <div>
            <p className="text-slate-500">Update Status</p>
            {canMutate ? (
              <select
                disabled={updatingStatus}
                value={finding.status}
                onChange={(e) => handleStatusChange(e.target.value)}
                className="guardian-input py-1 px-2 text-xs mt-1"
              >
                <option value="open">Open</option>
                <option value="in_progress">In Progress</option>
                <option value="resolved">Resolved</option>
                <option value="suppressed">Suppressed</option>
                <option value="false_positive">False Positive</option>
              </select>
            ) : (
              <p className="text-slate-300 mt-0.5 capitalize">{finding.status.replace(/_/g, ' ')}</p>
            )}
          </div>
        </div>
      </div>

      {/* AI Analysis Section */}
      {latestAI ? (
        <div className="guardian-card p-6 space-y-5 border-cyan-500/30">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700 pb-3">
            <div className="flex items-center gap-2">
              <Bot className="w-5 h-5 text-cyan-400" />
              <h2 className="text-base font-bold text-white">AI Security Analysis</h2>
            </div>
            <span className="text-[11px] font-mono px-2.5 py-1 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
              {latestAI.provider} · {latestAI.model_name}
            </span>
          </div>

          <div className="grid md:grid-cols-2 gap-4 text-sm">
            <div className="p-4 rounded-lg bg-navy-900/70 border border-navy-700/60">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-1.5">1. Simple Explanation</h3>
              <p className="text-slate-200 leading-relaxed">{latestAI.simple_explanation}</p>
            </div>
            <div className="p-4 rounded-lg bg-navy-900/70 border border-navy-700/60">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-1.5">2. Why It Matters</h3>
              <p className="text-slate-200 leading-relaxed">{latestAI.why_it_matters}</p>
            </div>
            <div className="p-4 rounded-lg bg-navy-900/70 border border-navy-700/60">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-orange-400 mb-1.5">3. Potential Business Impact</h3>
              <p className="text-slate-200 leading-relaxed">{latestAI.business_impact}</p>
            </div>
            <div className="p-4 rounded-lg bg-navy-900/70 border border-navy-700/60">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-red-400 mb-1.5">4. High-Level Attack Scenario</h3>
              <p className="text-slate-200 leading-relaxed">{latestAI.attack_scenario}</p>
            </div>
          </div>

          <div className="p-4 rounded-lg bg-navy-900/70 border border-navy-700/60 text-sm">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-amber-300 mb-1.5">5. Risk Level Explanation</h3>
            <p className="text-slate-200 leading-relaxed">{latestAI.risk_level_explanation}</p>
          </div>

          <div className="p-4 rounded-lg bg-navy-900/70 border border-navy-700/60 text-sm">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-400 mb-2">6. Recommended Remediation Steps</h3>
            <ol className="list-decimal list-inside space-y-1.5 text-slate-200">
              {(latestAI.remediation_steps || []).map((s, idx) => (
                <li key={idx}>{s}</li>
              ))}
            </ol>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-2">7. Secure Configuration Example</h3>
            <pre className="text-xs font-mono bg-navy-950 border border-navy-700 rounded-lg p-4 overflow-x-auto text-emerald-300">
              {latestAI.secure_configuration_example}
            </pre>
          </div>

          <p className="text-[11px] text-slate-400 italic">{latestAI.disclaimer}</p>
        </div>
      ) : (
        <div className="guardian-card p-6 text-center space-y-2 border-dashed">
          <Bot className="w-7 h-7 text-cyan-400 mx-auto" />
          <p className="text-sm font-medium text-slate-200">No AI analysis generated for this finding yet</p>
          <p className="text-xs text-slate-400">Click "Analyze with AI" above to generate an 8-section grounded security explanation.</p>
        </div>
      )}

      {/* Evidence, Remediation & References */}
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="guardian-card p-5 space-y-3">
          <h2 className="text-sm font-semibold text-white">Deterministic Detection Evidence</h2>
          <pre className="text-xs font-mono bg-navy-950 border border-navy-700 rounded-lg p-3 overflow-x-auto text-amber-200">
            {JSON.stringify(finding.evidence, null, 2)}
          </pre>
          <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider pt-2">Current Resource Config</h3>
          <pre className="text-xs font-mono bg-navy-950 border border-navy-700 rounded-lg p-3 overflow-x-auto text-slate-300 max-h-64">
            {JSON.stringify(resourceCfg, null, 2)}
          </pre>
        </div>

        <div className="guardian-card p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-white mb-2">Rule Remediation Guidance</h2>
            <p className="text-sm text-slate-300 leading-relaxed">{finding.remediation_summary}</p>
          </div>
          <div>
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Mapped Standards</h3>
            <div className="flex flex-wrap gap-1.5">
              {finding.compliance_mappings.map((c) => (
                <span key={c} className="px-2 py-0.5 rounded bg-blue-500/15 border border-blue-500/30 text-[11px] font-mono text-blue-300">
                  {c}
                </span>
              ))}
            </div>
          </div>
          <div>
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">8. AWS Documentation & References</h3>
            <ul className="space-y-1.5">
              {finding.references.map((r) => (
                <li key={r.url}>
                  <a href={r.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-xs text-cyan-400 hover:underline">
                    {r.title} <ExternalLink className="w-3 h-3" />
                  </a>
                </li>
              ))}
            </ul>
          </div>
          <p className="text-[11px] text-slate-500 pt-2 border-t border-navy-800">
            First detected: {formatDate(finding.first_detected_at)} · Last detected: {formatDate(finding.last_detected_at)}
          </p>
        </div>
      </div>
    </div>
  )
}
