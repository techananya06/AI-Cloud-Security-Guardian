import React, { useEffect, useState } from 'react'
import { Bot, Loader2, Send, Sparkles, User } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { ErrorBanner } from '../components/UI'

interface ChatMsg {
  role: 'user' | 'assistant'
  text: string
  provider?: string
}

const SUGGESTIONS = [
  'Which cloud resource is most vulnerable?',
  'Why is my S3 bucket insecure?',
  'How can I secure my IAM policies?',
  'What should I fix first?',
  'Explain my critical security findings.',
  'Generate a security improvement plan.',
]

export const AIAssistantPage: React.FC = () => {
  const [messages, setMessages] = useState<ChatMsg[]>([
    {
      role: 'assistant',
      text: 'Hello! I am AI Cloud Security Guardian. Every answer I provide is grounded strictly in the authorized cloud findings and resources stored in your organization database.',
    },
  ])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const [status, setStatus] = useState<any>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    api.get('/ai/status').then((r) => setStatus(r.data)).catch(() => {})
  }, [])

  const sendMessage = async (text: string) => {
    if (!text.trim() || loading) return
    setError('')
    setMessages((prev) => [...prev, { role: 'user', text }])
    setInput('')
    setLoading(true)
    try {
      const { data } = await api.post('/ai/chat', { message: text })
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', text: data.answer, provider: data.provider },
      ])
    } catch (err) {
      setError(extractErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-5 h-[calc(100vh-8rem)] flex flex-col">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <Bot className="w-6 h-6 text-cyan-400" /> AI Security Assistant
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Grounded Q&A strictly scoped to your authorized findings. Never fabricates scan results.
          </p>
        </div>
        {status && (
          <span className={`px-3 py-1 rounded-lg text-xs font-mono border self-start ${
            status.gemini_configured
              ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
              : 'bg-cyan-500/15 border-cyan-500/35 text-cyan-300'
          }`}>
            {status.gemini_configured ? `Gemini Active (${status.model_name})` : 'Grounded Fallback Engine'}
          </span>
        )}
      </div>

      {error && <ErrorBanner message={error} />}

      {/* Suggestions */}
      <div className="flex flex-wrap gap-2">
        {SUGGESTIONS.map((s) => (
          <button
            key={s}
            onClick={() => sendMessage(s)}
            className="inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-full bg-navy-850 hover:bg-navy-800 border border-navy-700 hover:border-cyan-500/40 text-slate-300 hover:text-cyan-300 transition"
          >
            <Sparkles className="w-3 h-3 text-cyan-400" /> {s}
          </button>
        ))}
      </div>

      {/* Chat Stream */}
      <div className="guardian-card flex-1 overflow-y-auto p-5 space-y-4">
        {messages.map((m, idx) => (
          <div key={idx} className={`flex gap-3 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
            {m.role === 'assistant' && (
              <div className="w-8 h-8 rounded-lg bg-cyan-500/20 border border-cyan-500/30 flex items-center justify-center shrink-0">
                <Bot className="w-4 h-4 text-cyan-300" />
              </div>
            )}
            <div className={`max-w-3xl rounded-xl px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
              m.role === 'user'
                ? 'bg-blue-600/30 border border-blue-500/40 text-white'
                : 'bg-navy-900 border border-navy-700 text-slate-200'
            }`}>
              {m.text}
              {m.provider && (
                <p className="text-[10px] font-mono text-slate-500 mt-2">Provider: {m.provider}</p>
              )}
            </div>
            {m.role === 'user' && (
              <div className="w-8 h-8 rounded-lg bg-blue-500/20 border border-blue-500/30 flex items-center justify-center shrink-0">
                <User className="w-4 h-4 text-blue-300" />
              </div>
            )}
          </div>
        ))}
        {loading && (
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Loader2 className="w-4 h-4 animate-spin text-cyan-400" /> Querying authorized findings and composing answer...
          </div>
        )}
      </div>

      {/* Input */}
      <form
        onSubmit={(e) => {
          e.preventDefault()
          sendMessage(input)
        }}
        className="flex gap-3"
      >
        <input
          id="ai-chat-input"
          className="guardian-input flex-1 py-3"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about your AWS misconfigurations, IAM risk, or remediation plan..."
        />
        <button type="submit" disabled={loading || !input.trim()} className="guardian-btn-primary px-5">
          <Send className="w-4 h-4" /> Send
        </button>
      </form>
    </div>
  )
}
