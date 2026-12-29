import React, { createContext, useContext, useEffect, useState } from 'react'
import { api } from '../services/api'
import { AuthResponse, User } from '../types'

interface AuthContextType {
  user: User | null
  token: string | null
  loading: boolean
  login: (email: string, password: string) => Promise<void>
  register: (payload: {
    email: string
    password: string
    full_name: string
    organization_name: string
    job_title?: string
  }) => Promise<void>
  logout: () => Promise<void>
  refreshUser: () => Promise<void>
  canMutate: boolean
  isAdmin: boolean
}

const AuthContext = createContext<AuthContextType | undefined>(undefined)

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('guardian_token'))
  const [user, setUser] = useState<User | null>(() => {
    const raw = localStorage.getItem('guardian_user')
    return raw ? JSON.parse(raw) : null
  })
  const [loading, setLoading] = useState<boolean>(!!localStorage.getItem('guardian_token'))

  const refreshUser = async () => {
    try {
      const { data } = await api.get<User>('/auth/me')
      setUser(data)
      localStorage.setItem('guardian_user', JSON.stringify(data))
    } catch {
      setToken(null)
      setUser(null)
      localStorage.removeItem('guardian_token')
      localStorage.removeItem('guardian_user')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (token) {
      refreshUser()
    } else {
      setLoading(false)
    }
  }, [])

  const saveAuth = (data: AuthResponse) => {
    localStorage.setItem('guardian_token', data.access_token)
    localStorage.setItem('guardian_user', JSON.stringify(data.user))
    setToken(data.access_token)
    setUser(data.user)
  }

  const login = async (email: string, password: string) => {
    const { data } = await api.post<AuthResponse>('/auth/login', { email, password })
    saveAuth(data)
  }

  const register = async (payload: {
    email: string
    password: string
    full_name: string
    organization_name: string
    job_title?: string
  }) => {
    const { data } = await api.post<AuthResponse>('/auth/register', payload)
    saveAuth(data)
  }

  const logout = async () => {
    try {
      await api.post('/auth/logout')
    } catch {
      // ignore if token already expired
    }
    localStorage.removeItem('guardian_token')
    localStorage.removeItem('guardian_user')
    setToken(null)
    setUser(null)
  }

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        loading,
        login,
        register,
        logout,
        refreshUser,
        canMutate: user?.role === 'admin' || user?.role === 'analyst',
        isAdmin: user?.role === 'admin',
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}
