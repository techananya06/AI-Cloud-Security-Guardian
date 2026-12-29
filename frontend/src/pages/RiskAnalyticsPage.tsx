import React, { useEffect, useState } from 'react'
import { Info } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis, BarChart, Bar } from 'recharts'
import { api, extractErrorMessage } from '../services/api'
import { ErrorBanner, LoadingState } from '../components/UI'

export const RiskAnalyticsPage: React.FC = () => {
  const [score, setScore] = useState<any>(null)
  const [trends, setTrends] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    Promise.all([api.get('/risk/score'), api.get('/risk/trends')])
      .then(([sRes, tRes]) => {
        setScore(sRes.data)
        setTrends(tRes.data.trends || [])
      })
      .catch((err) => setError(extractErrorMessage(err)))
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <LoadingState />
  if (error) return <ErrorBanner message={error} />

  const sevData = [
    { name: 'Critical', count: score?.critical_count || 0 },
    { name: 'High', count: score?.high_count || 0 },
    { name: 'Medium', count: score?.medium_count || 0 },
    { name: 'Low', count: score?.low_count || 0 },
    { name: 'Info', count: score?.informational_count || 0 },
  ]

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Risk Analytics & Scoring Methodology</h1>
        <p className="text-sm text-slate-400 mt-1">{score?.methodology?.disclaimer}</p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="guardian-card p-5">
          <p className="text-xs text-slate-400">Overall Security Score</p>
          <p className="text-4xl font-bold text-cyan-400 mt-2">{score?.overall_score}<span className="text-base text-slate-500">/100</span></p>
          <p className="text-xs text-slate-300 mt-1">{score?.risk_rating}</p>
        </div>
        <div className="guardian-card p-5">
          <p className="text-xs text-slate-400">Security Posture %</p>
          <p className="text-4xl font-bold text-white mt-2">{score?.security_posture_percentage}%</p>
          <p className="text-xs text-slate-400 mt-1">Based on {score?.total_resources} resources</p>
        </div>
        <div className="guardian-card p-5">
          <p className="text-xs text-slate-400">Open Findings</p>
          <p className="text-4xl font-bold text-red-400 mt-2">{score?.open_findings}</p>
          <p className="text-xs text-slate-400 mt-1">{score?.critical_count} critical · {score?.high_count} high</p>
        </div>
        <div className="guardian-card p-5">
          <p className="text-xs text-slate-400">Resolved Findings</p>
          <p className="text-4xl font-bold text-emerald-400 mt-2">{score?.resolved_findings}</p>
          <p className="text-xs text-slate-400 mt-1">of {score?.total_findings} total recorded</p>
        </div>
      </div>

      <div className="grid lg:grid-cols-2 gap-5">
        <div className="guardian-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Risk Score Trend Over Time</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trends.map((t) => ({ ...t, label: new Date(t.date).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) }))}>
                <CartesianGrid strokeDasharray="3 3" stroke="#182b4b" />
                <XAxis dataKey="label" stroke="#64748b" fontSize={12} />
                <YAxis domain={[0, 100]} stroke="#64748b" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1729', borderColor: '#243b61', borderRadius: 8 }} />
                <Area type="monotone" dataKey="security_score" name="Score" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.2} strokeWidth={2.5} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="guardian-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Open Findings by Severity</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={sevData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#182b4b" vertical={false} />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1729', borderColor: '#243b61', borderRadius: 8 }} />
                <Bar dataKey="count" fill="#3b82f6" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="guardian-card p-6 space-y-4">
        <div className="flex items-center gap-2 text-cyan-400">
          <Info className="w-5 h-5" />
          <h2 className="text-base font-semibold text-white">Scoring Methodology</h2>
        </div>
        <div className="grid md:grid-cols-2 gap-4 text-xs">
          <div className="p-4 rounded-lg bg-navy-900 border border-navy-700 space-y-2">
            <p className="font-semibold text-slate-200">Per-Finding Risk Score (0–100)</p>
            <code className="block font-mono text-cyan-300 leading-relaxed">{score?.methodology?.finding_score_formula}</code>
            <p className="text-slate-400">Factors include rule severity, public/internet exposure, resource criticality, exploitability indicator, and potential business impact.</p>
          </div>
          <div className="p-4 rounded-lg bg-navy-900 border border-navy-700 space-y-2">
            <p className="font-semibold text-slate-200">Overall Cloud Posture Score (0–100)</p>
            <code className="block font-mono text-cyan-300 leading-relaxed">{score?.methodology?.overall_score_formula}</code>
            <p className="text-slate-400">Higher scores indicate fewer weighted open risks normalized by total discovered resources. Resolving findings immediately improves your score.</p>
          </div>
        </div>
      </div>
    </div>
  )
}
