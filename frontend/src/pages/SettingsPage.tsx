import React, { useEffect, useState } from 'react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { User } from '../types'
import { ErrorBanner, formatDate, ToastBanner } from '../components/UI'

export const SettingsPage: React.FC = () => {
  const { user, refreshUser, isAdmin, canMutate } = useAuth()
  const [fullName, setFullName] = useState(user?.full_name || '')
  const [jobTitle, setJobTitle] = useState(user?.job_title || '')
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [orgUsers, setOrgUsers] = useState<User[]>([])
  const [auditLogs, setAuditLogs] = useState<any[]>([])
  const [error, setError] = useState('')
  const [toast, setToast] = useState<string | null>(null)

  useEffect(() => {
    if (isAdmin) {
      api.get<User[]>('/auth/users').then((r) => setOrgUsers(r.data)).catch(() => {})
    }
    if (canMutate) {
      api.get('/audit-logs?limit=25').then((r) => setAuditLogs(r.data)).catch(() => {})
    }
  }, [isAdmin, canMutate])

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await api.patch('/auth/me', {
        full_name: fullName,
        job_title: jobTitle || undefined,
        current_password: currentPassword || undefined,
        new_password: newPassword || undefined,
      })
      await refreshUser()
      setCurrentPassword('')
      setNewPassword('')
      setToast('Profile updated successfully.')
    } catch (err) {
      setError(extractErrorMessage(err))
    }
  }

  const handleRoleChange = async (userId: string, role: string) => {
    try {
      await api.patch(`/auth/users/${userId}/role`, { role })
      const { data } = await api.get<User[]>('/auth/users')
      setOrgUsers(data)
      setToast('User role updated.')
    } catch (err) {
      setError(extractErrorMessage(err))
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">User Settings & Organization Governance</h1>
        <p className="text-sm text-slate-400 mt-1">Manage your profile, password, RBAC members, and audit trail.</p>
      </div>

      {error && <ErrorBanner message={error} />}
      {toast && <ToastBanner type="success" message={toast} onClose={() => setToast(null)} />}

      <form onSubmit={handleSaveProfile} className="guardian-card p-6 space-y-4 max-w-2xl">
        <h2 className="text-base font-semibold text-white">Profile & Security</h2>
        <div className="grid sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Full Name</label>
            <input className="guardian-input" value={fullName} onChange={(e) => setFullName(e.target.value)} required />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Job Title</label>
            <input className="guardian-input" value={jobTitle} onChange={(e) => setJobTitle(e.target.value)} />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Current Password (for change)</label>
            <input type="password" className="guardian-input" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">New Password</label>
            <input type="password" className="guardian-input" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
          </div>
        </div>
        <button type="submit" className="guardian-btn-primary">Save Changes</button>
      </form>

      {isAdmin && orgUsers.length > 0 && (
        <div className="guardian-card p-5 space-y-3">
          <h2 className="text-base font-semibold text-white">Organization Members & RBAC</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="text-xs text-slate-400 border-b border-navy-700">
                <tr>
                  <th className="py-2 pr-4">Name</th>
                  <th className="py-2 pr-4">Email</th>
                  <th className="py-2 pr-4">Role</th>
                  <th className="py-2">Last Login</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {orgUsers.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 pr-4 text-white font-medium">{u.full_name}</td>
                    <td className="py-2.5 pr-4 text-slate-300 text-xs">{u.email}</td>
                    <td className="py-2.5 pr-4">
                      <select
                        value={u.role}
                        onChange={(e) => handleRoleChange(u.id, e.target.value)}
                        className="guardian-input py-1 px-2 text-xs w-32"
                      >
                        <option value="admin">Admin</option>
                        <option value="analyst">Analyst</option>
                        <option value="viewer">Viewer</option>
                      </select>
                    </td>
                    <td className="py-2.5 text-xs text-slate-400">{formatDate(u.last_login_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {canMutate && auditLogs.length > 0 && (
        <div className="guardian-card p-5 space-y-3">
          <h2 className="text-base font-semibold text-white">Immutable Audit Log</h2>
          <div className="overflow-x-auto max-h-80 overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-navy-700">
                <tr>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Actor</th>
                  <th className="py-2 pr-3">Resource</th>
                  <th className="py-2">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {auditLogs.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{a.action}</td>
                    <td className="py-2 pr-3 text-slate-300">{a.actor_email}</td>
                    <td className="py-2 pr-3 text-slate-400">{a.resource_type}</td>
                    <td className="py-2 text-slate-500">{formatDate(a.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
