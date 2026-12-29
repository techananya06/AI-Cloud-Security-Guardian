import React, { useEffect, useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  Bell,
  Bot,
  CheckSquare,
  Cloud,
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Search,
  Server,
  Settings,
  Shield,
  Wrench,
  X,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { api, isDemoSandbox } from '../services/api'
import { NotificationItem } from '../types'

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/accounts', label: 'AWS Accounts', icon: Cloud },
  { to: '/resources', label: 'Cloud Inventory', icon: Server },
  { to: '/findings', label: 'Security Findings', icon: AlertTriangle },
  { to: '/ai-assistant', label: 'AI Assistant', icon: Bot },
  { to: '/risk-analytics', label: 'Risk Analytics', icon: Activity },
  { to: '/compliance', label: 'Compliance', icon: CheckSquare },
  { to: '/remediation', label: 'Remediation', icon: Wrench },
  { to: '/scans', label: 'Scan History', icon: History },
  { to: '/reports', label: 'Security Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
]

export const AppLayout: React.FC = () => {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [globalSearch, setGlobalSearch] = useState('')
  const [notifOpen, setNotifOpen] = useState(false)
  const [notifications, setNotifications] = useState<NotificationItem[]>([])
  const [unreadCount, setUnreadCount] = useState(0)

  const loadNotifications = async () => {
    try {
      const { data } = await api.get('/notifications')
      setNotifications(data.items || [])
      setUnreadCount(data.unread_count || 0)
    } catch {
      // ignore quietly
    }
  }

  useEffect(() => {
    loadNotifications()
  }, [])

  const handleMarkRead = async (id: string) => {
    await api.patch(`/notifications/${id}/read`)
    loadNotifications()
  }

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (globalSearch.trim()) {
      navigate(`/findings?search=${encodeURIComponent(globalSearch.trim())}`)
      setGlobalSearch('')
    }
  }

  const handleLogout = async () => {
    await logout()
    navigate('/login')
  }

  return (
    <div className="min-h-screen flex bg-navy-950 text-slate-100">
      {/* Mobile Overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-navy-900 border-r border-navy-700/80 flex flex-col transition-transform lg:translate-x-0 lg:static ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-navy-700/80">
          <NavLink to="/dashboard" className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-600 to-cyan-500 flex items-center justify-center shadow-lg shadow-blue-950/60">
              <Shield className="w-4.5 h-4.5 text-white" />
            </div>
            <div className="leading-tight">
              <p className="text-sm font-bold text-white tracking-tight">Cloud Guardian</p>
              <p className="text-[10px] font-medium text-cyan-400 uppercase tracking-wider">AI CSPM Platform</p>
            </div>
          </NavLink>
          <button onClick={() => setSidebarOpen(false)} className="lg:hidden text-slate-400 hover:text-white">
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                  isActive
                    ? 'bg-gradient-to-r from-blue-600/25 to-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-navy-800/80 border border-transparent'
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-navy-700/80">
          <div className="rounded-lg bg-navy-850 border border-navy-700/70 p-3 mb-2">
            <p className="text-xs font-semibold text-white truncate">{user?.full_name}</p>
            <p className="text-[11px] text-slate-400 truncate">{user?.email}</p>
            <div className="mt-2 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded bg-blue-500/20 text-blue-300 border border-blue-500/30">
                {user?.role}
              </span>
              <span className="text-[10px] text-slate-500 truncate max-w-[110px]">{user?.organization_name}</span>
            </div>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-sm text-slate-400 hover:text-red-300 hover:bg-red-500/10 transition"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-navy-900/85 backdrop-blur border-b border-navy-700/80 px-4 lg:px-6 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 flex-1 max-w-lg">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 rounded-lg text-slate-400 hover:text-white hover:bg-navy-800"
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <form onSubmit={handleSearchSubmit} className="relative flex-1">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search findings, rules (e.g. AWS-S3-001), or issues..."
                className="w-full bg-navy-950 border border-navy-700 rounded-lg pl-9 pr-3 py-1.5 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </form>
          </div>

          <div className="flex items-center gap-3 relative">
            {isDemoSandbox && (
              <span
                title="Running statically in browser sandbox with DEMO DATA. Set VITE_API_BASE_URL to connect a live FastAPI backend."
                className="hidden sm:inline-flex items-center px-2.5 py-1 rounded-md text-[10px] font-semibold uppercase tracking-wider bg-cyan-500/15 text-cyan-300 border border-cyan-500/35"
              >
                Browser Sandbox · Demo Data
              </span>
            )}
            <button
              onClick={() => {
                setNotifOpen(!notifOpen)
                loadNotifications()
              }}
              className="relative p-2 rounded-lg bg-navy-850 border border-navy-700 text-slate-300 hover:text-white hover:border-cyan-500/40 transition"
              aria-label="Notifications"
            >
              <Bell className="w-4 h-4" />
              {unreadCount > 0 && (
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-red-500 text-[10px] font-bold text-white flex items-center justify-center">
                  {unreadCount > 9 ? '9+' : unreadCount}
                </span>
              )}
            </button>

            {notifOpen && (
              <div className="absolute right-0 top-12 w-80 sm:w-96 guardian-card p-3 z-50 max-h-96 overflow-y-auto">
                <div className="flex items-center justify-between pb-2 mb-2 border-b border-navy-700">
                  <span className="text-sm font-semibold text-white">Notifications</span>
                  <button onClick={() => setNotifOpen(false)} className="text-xs text-slate-400 hover:text-white">Close</button>
                </div>
                {notifications.length === 0 ? (
                  <p className="text-xs text-slate-400 py-4 text-center">No notifications yet.</p>
                ) : (
                  <div className="space-y-2">
                    {notifications.map((n) => (
                      <div
                        key={n.id}
                        className={`p-2.5 rounded-lg border text-xs ${
                          n.is_read ? 'bg-navy-900/50 border-navy-800 text-slate-400' : 'bg-navy-800/80 border-cyan-500/30 text-slate-200'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <p className="font-semibold text-slate-100">{n.title}</p>
                          {!n.is_read && (
                            <button onClick={() => handleMarkRead(n.id)} className="text-[10px] text-cyan-400 hover:underline shrink-0">
                              Mark read
                            </button>
                          )}
                        </div>
                        <p className="mt-1 text-slate-400 leading-relaxed">{n.message}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
