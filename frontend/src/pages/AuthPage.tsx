import React, { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Shield, Loader2 } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { api, extractErrorMessage } from '../services/api'
import { ErrorBanner, ToastBanner } from '../components/UI'

export const AuthPage: React.FC<{ mode: 'login' | 'register' | 'forgot' }> = ({ mode }) => {
  const { login, register } = useAuth()
  const navigate = useNavigate()

  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [fullName, setFullName] = useState('')
  const [orgName, setOrgName] = useState('')
  const [jobTitle, setJobTitle] = useState('')
  const [resetToken, setResetToken] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [step, setStep] = useState<'request' | 'reset'>('request')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [info, setInfo] = useState('')

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setInfo('')
    setLoading(true)
    try {
      if (mode === 'login') {
        await login(email, password)
        navigate('/dashboard')
      } else if (mode === 'register') {
        await register({
          email,
          password,
          full_name: fullName,
          organization_name: orgName,
          job_title: jobTitle || undefined,
        })
        navigate('/dashboard')
      } else if (step === 'request') {
        const { data } = await api.post('/auth/forgot-password', { email })
        setInfo(data.message + (data.dev_reset_token ? ` (Dev reset token: ${data.dev_reset_token})` : ''))
        if (data.dev_reset_token) setResetToken(data.dev_reset_token)
        setStep('reset')
      } else {
        const { data } = await api.post('/auth/reset-password', { token: resetToken, new_password: newPassword })
        setInfo(data.message)
      }
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  const fillDemo = (role: 'admin' | 'analyst' | 'viewer') => {
    setEmail(`${role}@guardian.demo`)
    setPassword('Guardian123!')
  }

  return (
    <div className="min-h-screen bg-navy-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center space-y-2">
          <Link to="/" className="inline-flex items-center gap-2.5">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-600 to-cyan-500 flex items-center justify-center shadow-lg">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <span className="text-xl font-bold text-white tracking-tight">Cloud Guardian</span>
          </Link>
          <p className="text-sm text-slate-400">
            {mode === 'login'
              ? 'Sign in to your CSPM command center'
              : mode === 'register'
              ? 'Create your organization workspace'
              : 'Reset your account password'}
          </p>
        </div>

        <div className="guardian-card p-6 space-y-5">
          {error && <ErrorBanner message={error} />}
          {info && <ToastBanner type="success" message={info} onClose={() => setInfo('')} />}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                  <input id="reg-fullname" className="guardian-input" value={fullName} onChange={(e) => setFullName(e.target.value)} required placeholder="Alex Rivera" />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Organization Name</label>
                  <input id="reg-org" className="guardian-input" value={orgName} onChange={(e) => setOrgName(e.target.value)} required placeholder="Acme Cloud Corp" />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Job Title (optional)</label>
                  <input id="reg-title" className="guardian-input" value={jobTitle} onChange={(e) => setJobTitle(e.target.value)} placeholder="Cloud Security Engineer" />
                </div>
              </>
            )}

            {(mode !== 'forgot' || step === 'request') && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
                <input id="auth-email" type="email" className="guardian-input" value={email} onChange={(e) => setEmail(e.target.value)} required placeholder="you@company.com" />
              </div>
            )}

            {mode !== 'forgot' && (
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-xs font-medium text-slate-300">Password</label>
                  {mode === 'login' && (
                    <Link to="/forgot-password" className="text-xs text-cyan-400 hover:underline">Forgot password?</Link>
                  )}
                </div>
                <input id="auth-password" type="password" className="guardian-input" value={password} onChange={(e) => setPassword(e.target.value)} required placeholder="••••••••" />
              </div>
            )}

            {mode === 'forgot' && step === 'reset' && (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Reset Token</label>
                  <input className="guardian-input font-mono text-xs" value={resetToken} onChange={(e) => setResetToken(e.target.value)} required />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">New Password</label>
                  <input type="password" className="guardian-input" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required minLength={8} />
                </div>
              </>
            )}

            <button id="auth-submit" type="submit" disabled={loading} className="guardian-btn-primary w-full py-2.5">
              {loading && <Loader2 className="w-4 h-4 animate-spin" />}
              {mode === 'login'
                ? 'Sign In'
                : mode === 'register'
                ? 'Create Account'
                : step === 'request'
                ? 'Send Reset Token'
                : 'Reset Password'}
            </button>
          </form>

          {mode === 'login' && (
            <div className="pt-4 border-t border-navy-700/80 space-y-2.5">
              <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400 text-center">
                Quick-Fill Seeded Demo Credentials
              </p>
              <div className="grid grid-cols-3 gap-2">
                {(['admin', 'analyst', 'viewer'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => fillDemo(r)}
                    className="px-2 py-1.5 rounded-lg bg-navy-800 hover:bg-navy-700 border border-navy-600/80 text-xs font-medium capitalize text-cyan-300 transition"
                  >
                    {r}
                  </button>
                ))}
              </div>
              <p className="text-[11px] text-slate-500 text-center">Password: <code className="text-slate-300">Guardian123!</code></p>
            </div>
          )}

          <div className="text-center text-xs text-slate-400">
            {mode === 'login' ? (
              <>New organization? <Link to="/register" className="text-cyan-400 hover:underline font-medium">Create an account</Link></>
            ) : (
              <>Already have an account? <Link to="/login" className="text-cyan-400 hover:underline font-medium">Sign in</Link></>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
