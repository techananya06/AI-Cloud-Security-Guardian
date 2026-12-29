import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Cloud,
  RefreshCw,
  Server,
  ShieldCheck,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api, extractErrorMessage } from '../services/api'
import { CloudAccount } from '../types'
import { DemoBadge, ErrorBanner, formatDate, LoadingState, StatusBadge } from '../components/UI'

export const DashboardPage: React.FC = () => {
  const [data, setData] = useState<any>(null)
  const [accounts, setAccounts] = useState<CloudAccount[]>([])
  const [filters, setFilters] = useState({
    account_id: '',
    region: '',
    severity: '',
    resource_type: '',
    status: '',
  })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const params: Record<string, string> = {}
      Object.entries(filters).forEach(([k, v]) => {
        if (v) params[k] = v
      })
      const [dashRes, accRes] = await Promise.all([
        api.get('/dashboard/summary', { params }),
        api.get<CloudAccount[]>('/accounts'),
      ])
      setData(dashRes.data)
      setAccounts(accRes.data)
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [filters.account_id, filters.region, filters.severity, filters.resource_type, filters.status])

  if (loading && !data) return <LoadingState label="Aggregating security posture from database..." />

  const kpis = data?.kpis || {}
  const scoreColor =
    kpis.overall_security_score >= 80
      ? 'text-emerald-400'
      : kpis.overall_security_score >= 55
      ? 'text-amber-300'
      : 'text-red-400'

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold text-white tracking-tight">Security Posture Dashboard</h1>
            {data?.has_demo_data && <DemoBadge />}
          </div>
          <p className="text-sm text-slate-400 mt-1">{data?.score_disclaimer}</p>
        </div>
        <button onClick={load} className="guardian-btn-secondary self-start">
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}

      {/* Filter Bar */}
      <div className="guardian-card p-3.5 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        <select
          className="guardian-input py-1.5 text-xs"
          value={filters.account_id}
          onChange={(e) => setFilters({ ...filters, account_id: e.target.value })}
        >
          <option value="">All AWS Accounts</option>
          {accounts.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name} ({a.aws_account_id})
            </option>
          ))}
        </select>
        <select
          className="guardian-input py-1.5 text-xs"
          value={filters.region}
          onChange={(e) => setFilters({ ...filters, region: e.target.value })}
        >
          <option value="">All Regions</option>
          {(data?.available_regions || []).map((r: string) => (
            <option key={r} value={r}>{r}</option>
          ))}
        </select>
        <select
          className="guardian-input py-1.5 text-xs"
          value={filters.severity}
          onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          className="guardian-input py-1.5 text-xs"
          value={filters.resource_type}
          onChange={(e) => setFilters({ ...filters, resource_type: e.target.value })}
        >
          <option value="">All Resource Types</option>
          <option value="s3_bucket">S3 Bucket</option>
          <option value="iam_user">IAM User</option>
          <option value="iam_policy">IAM Policy</option>
          <option value="ec2_instance">EC2 Instance</option>
          <option value="security_group">Security Group</option>
          <option value="cloudtrail">CloudTrail</option>
        </select>
        <select
          className="guardian-input py-1.5 text-xs"
          value={filters.status}
          onChange={(e) => setFilters({ ...filters, status: e.target.value })}
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In Progress</option>
          <option value="resolved">Resolved</option>
          <option value="suppressed">Suppressed</option>
        </select>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        <div className="guardian-card p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Security Score</span>
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
          </div>
          <p className={`text-3xl font-bold mt-2 ${scoreColor}`}>
            {kpis.overall_security_score ?? 100}
            <span className="text-sm font-normal text-slate-500">/100</span>
          </p>
        </div>
        <div className="guardian-card p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>AWS Accounts</span>
            <Cloud className="w-4 h-4 text-blue-400" />
          </div>
          <p className="text-3xl font-bold text-white mt-2">{kpis.total_accounts ?? 0}</p>
        </div>
        <div className="guardian-card p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Scanned Resources</span>
            <Server className="w-4 h-4 text-cyan-400" />
          </div>
          <p className="text-3xl font-bold text-white mt-2">{kpis.total_resources ?? 0}</p>
        </div>
        <div className="guardian-card p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Findings</span>
            <Activity className="w-4 h-4 text-slate-300" />
          </div>
          <p className="text-3xl font-bold text-white mt-2">{kpis.total_findings ?? 0}</p>
        </div>
        <div className="guardian-card p-4 border-red-500/30">
          <div className="flex items-center justify-between text-xs text-red-300">
            <span>Critical Open</span>
            <AlertOctagon className="w-4 h-4 text-red-400" />
          </div>
          <p className="text-3xl font-bold text-red-400 mt-2">{kpis.critical_findings ?? 0}</p>
        </div>
        <div className="guardian-card p-4 border-orange-500/25">
          <div className="flex items-center justify-between text-xs text-orange-300">
            <span>High Open</span>
            <AlertTriangle className="w-4 h-4 text-orange-400" />
          </div>
          <p className="text-3xl font-bold text-orange-400 mt-2">{kpis.high_findings ?? 0}</p>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid lg:grid-cols-3 gap-5">
        {/* Trend */}
        <div className="guardian-card p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold text-white mb-4">Security Score Trend</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={(data?.score_trend || []).map((t: any) => ({ ...t, label: new Date(t.date).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) }))}>
                <defs>
                  <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#182b4b" />
                <XAxis dataKey="label" stroke="#64748b" fontSize={12} />
                <YAxis domain={[0, 100]} stroke="#64748b" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1729', borderColor: '#243b61', borderRadius: 8, color: '#e2e8f0' }} />
                <Area type="monotone" dataKey="security_score" name="Security Score" stroke="#06b6d4" strokeWidth={2.5} fill="url(#scoreGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Distribution */}
        <div className="guardian-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Open Risk Distribution</h2>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={(data?.risk_distribution || []).filter((d: any) => d.value > 0)} dataKey="value" nameKey="name" innerRadius={48} outerRadius={78} paddingAngle={3}>
                  {(data?.risk_distribution || []).filter((d: any) => d.value > 0).map((entry: any) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0c1729', borderColor: '#243b61', borderRadius: 8, color: '#e2e8f0' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap justify-center gap-3 mt-2 text-xs text-slate-300">
            {(data?.risk_distribution || []).map((d: any) => (
              <span key={d.name} className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: d.color }} />
                {d.name}: {d.value}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Category Chart & Top 5 Risky Resources */}
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="guardian-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Vulnerability Categories</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.category_breakdown || []} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#182b4b" horizontal={false} />
                <XAxis type="number" stroke="#64748b" fontSize={12} allowDecimals={false} />
                <YAxis type="category" dataKey="category" stroke="#94a3b8" fontSize={11} width={120} />
                <Tooltip contentStyle={{ backgroundColor: '#0c1729', borderColor: '#243b61', borderRadius: 8, color: '#e2e8f0' }} />
                <Bar dataKey="count" name="Findings" fill="#3b82f6" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="guardian-card p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Top 5 Risky Cloud Resources</h2>
            <Link to="/findings" className="text-xs text-cyan-400 hover:underline">View all findings</Link>
          </div>
          <div className="space-y-2.5">
            {(data?.top_risky_resources || []).length === 0 ? (
              <p className="text-sm text-slate-400 py-8 text-center">No open risky resources for current filter.</p>
            ) : (
              data.top_risky_resources.map((r: any) => (
                <div key={r.resource_db_id} className="flex items-center justify-between gap-3 p-3 rounded-lg bg-navy-900/70 border border-navy-700/60">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <p className="text-sm font-medium text-white truncate">{r.resource_name}</p>
                      {r.is_demo && <DemoBadge />}
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">
                      {r.service.toUpperCase()} · {r.resource_type} · {r.region} · Exposure: <span className="text-slate-200">{r.exposure}</span>
                    </p>
                  </div>
                  <div className="text-right shrink-0">
                    <p className="text-sm font-bold text-red-400">{r.findings_count} issue{r.findings_count !== 1 ? 's' : ''}</p>
                    <p className="text-[11px] text-slate-400">Max score {r.max_risk_score}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Recent Scans & Recent Activities */}
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="guardian-card p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">Recent Security Scans</h2>
            <Link to="/scans" className="text-xs text-cyan-400 hover:underline">Scan history</Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-navy-700">
                <tr>
                  <th className="py-2 pr-3">Account</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Resources</th>
                  <th className="py-2 pr-3">Findings</th>
                  <th className="py-2">Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {(data?.recent_scans || []).map((s: any) => (
                  <tr key={s.id}>
                    <td className="py-2.5 pr-3 font-medium text-slate-200">{s.account_name}</td>
                    <td className="py-2.5 pr-3"><StatusBadge status={s.status} /></td>
                    <td className="py-2.5 pr-3 text-slate-300">{s.resources_scanned}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{s.findings_total}</td>
                    <td className="py-2.5 font-semibold text-cyan-300">{s.security_score}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="guardian-card p-5">
          <h2 className="text-sm font-semibold text-white mb-3">Recent Security Activities</h2>
          <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
            {(data?.recent_activities || []).length === 0 ? (
              <p className="text-xs text-slate-400 py-6 text-center">No recent activity logged.</p>
            ) : (
              data.recent_activities.map((a: any) => (
                <div key={a.id} className="flex items-start justify-between gap-2 text-xs p-2.5 rounded-lg bg-navy-900/60 border border-navy-800">
                  <div>
                    <p className="font-mono text-cyan-300">{a.action}</p>
                    <p className="text-slate-400 mt-0.5">{a.actor_email} · {a.resource_type}</p>
                  </div>
                  <span className="text-[11px] text-slate-500 shrink-0">{formatDate(a.created_at)}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
