import axios from 'axios'
import { demoSandboxAdapter } from './demoAdapter'

const configuredApiUrl = import.meta.env.VITE_API_BASE_URL
export const isDemoSandbox =
  import.meta.env.VITE_DEMO_SANDBOX === 'true' && !configuredApiUrl

const baseURL = configuredApiUrl || '/api'

export const api = axios.create({
  baseURL,
  headers: { 'Content-Type': 'application/json' },
  withCredentials: !isDemoSandbox,
  adapter: isDemoSandbox ? demoSandboxAdapter : undefined,
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('guardian_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    const hashPath = window.location.hash.replace(/^#/, '') || '/'
    const isAuthRoute = hashPath.startsWith('/login') || hashPath.startsWith('/register') || hashPath === '/'
    if (err.response?.status === 401 && !isAuthRoute) {
      localStorage.removeItem('guardian_token')
      localStorage.removeItem('guardian_user')
      window.location.hash = '#/login'
    }
    return Promise.reject(err)
  }
)

export function extractErrorMessage(err: any, fallback = 'An unexpected error occurred.'): string {
  const detail = err?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail) && detail[0]?.msg) return detail[0].msg
  return err?.message || fallback
}
