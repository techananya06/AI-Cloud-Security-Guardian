import React from 'react'
import { Link } from 'react-router-dom'
import { ArrowRight, Bot, CheckCircle2, Lock, Radar, Shield, ShieldCheck, Wrench } from 'lucide-react'

export const LandingPage: React.FC = () => {
  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      {/* Nav */}
      <header className="border-b border-navy-800/90 bg-navy-950/90 backdrop-blur sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-600 to-cyan-500 flex items-center justify-center">
              <Shield className="w-4 h-4 text-white" />
            </div>
            <span className="font-bold text-white tracking-tight">AI Cloud Security Guardian</span>
          </div>
          <div className="flex items-center gap-3">
            <Link to="/login" className="text-sm font-medium text-slate-300 hover:text-white px-3 py-1.5 transition">
              Sign In
            </Link>
            <Link to="/register" className="guardian-btn-primary">
              Get Started <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </header>

      {/* Hero */}
      <section className="max-w-7xl mx-auto px-6 pt-20 pb-16 grid lg:grid-cols-2 gap-12 items-center">
        <div className="space-y-6">
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-cyan-400">
            AWS Cloud Security Posture Management
          </p>
          <h1 className="text-4xl sm:text-5xl font-bold text-white leading-[1.12] tracking-tight">
            Deterministic cloud security scanning, explained by AI.
          </h1>
          <p className="text-lg text-slate-300 leading-relaxed max-w-xl">
            Connect AWS accounts using least-privilege cross-account IAM roles, detect real S3, IAM, EC2, and CloudTrail misconfigurations, quantify risk, map compliance frameworks, and run approval-gated remediation.
          </p>
          <div className="flex flex-wrap gap-3 pt-2">
            <Link to="/login" className="guardian-btn-primary px-6 py-3 text-base">
              Launch Demo Console <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/register" className="guardian-btn-secondary px-6 py-3 text-base">
              Create Organization
            </Link>
          </div>
          <div className="flex flex-wrap gap-x-6 gap-y-2 pt-3 text-xs text-slate-400">
            <span className="flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4 text-emerald-400" /> Read-only by default</span>
            <span className="flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4 text-emerald-400" /> Cross-account IAM + ExternalId</span>
            <span className="flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4 text-emerald-400" /> Zero hardcoded AWS keys</span>
          </div>
        </div>

        {/* Clean architecture card preview */}
        <div className="guardian-card p-6 space-y-5 bg-gradient-to-b from-navy-850 to-navy-900">
          <div className="flex items-center justify-between border-b border-navy-700 pb-4">
            <div>
              <p className="text-xs text-slate-400 uppercase tracking-wider">Platform Capabilities</p>
              <p className="text-base font-semibold text-white mt-0.5">End-to-End CSPM Pipeline</p>
            </div>
            <span className="px-2.5 py-1 rounded-md bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-xs font-semibold">
              19 Active Rules
            </span>
          </div>
          <div className="space-y-3">
            {[
              { step: '01', title: 'Least-Privilege Scan', desc: 'Boto3 inspects S3, IAM, EC2, Security Groups & CloudTrail across regions.' },
              { step: '02', title: 'Deterministic Rule Engine', desc: 'Versioned Python rules flag misconfigurations without LLM guesswork.' },
              { step: '03', title: 'Risk Scoring & Compliance', desc: 'Weights severity, exposure, criticality & maps CIS, NIST, WAR, ISO 27001.' },
              { step: '04', title: 'Gemini AI Explanations', desc: 'Grounded impact, attack scenarios & secure configs (with safe fallback).' },
              { step: '05', title: 'Approval-Gated Remediation', desc: 'Mandatory dry-run diff, Admin sign-off, audit log & post-fix verification.' },
            ].map((item) => (
              <div key={item.step} className="flex gap-3.5 items-start p-3 rounded-lg bg-navy-900/70 border border-navy-700/60">
                <span className="font-mono text-xs font-semibold text-cyan-400 mt-0.5">{item.step}</span>
                <div>
                  <p className="text-sm font-semibold text-white">{item.title}</p>
                  <p className="text-xs text-slate-400 mt-0.5">{item.desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Feature Grid */}
      <section className="max-w-7xl mx-auto px-6 py-14 border-t border-navy-800/80">
        <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-5">
          {[
            { icon: Radar, title: 'Multi-Region Scanner', desc: 'Region-aware AWS inventory with resilient error handling and Celery async worker support.' },
            { icon: Bot, title: 'Grounded AI Analyst', desc: 'Gemini API analyzes only verified database findings—never invents vulnerabilities.' },
            { icon: Wrench, title: 'Safe Remediation', desc: 'Opt-in allow-listed handlers with dry-run previews and explicit Admin confirmation.' },
            { icon: Lock, title: 'Enterprise Security', desc: 'Argon2id hashing, JWT revocation, RBAC, Fernet encryption, and tenant isolation.' },
          ].map(({ icon: Icon, title, desc }) => (
            <div key={title} className="guardian-card p-5 space-y-3 hover:border-cyan-500/40 transition">
              <div className="w-9 h-9 rounded-lg bg-blue-500/15 border border-blue-500/30 flex items-center justify-center text-cyan-400">
                <Icon className="w-5 h-5" />
              </div>
              <h2 className="text-base font-semibold text-white">{title}</h2>
              <p className="text-sm text-slate-400 leading-relaxed">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      <footer className="border-t border-navy-800/80 py-8 text-center text-xs text-slate-500">
        <div className="flex items-center justify-center gap-2 mb-1">
          <ShieldCheck className="w-4 h-4 text-cyan-500" />
          <span className="text-slate-400 font-medium">AI Cloud Security Guardian</span>
        </div>
        <p>Demo mode included for immediate exploration without AWS credentials. Demo resources are strictly labeled DEMO DATA.</p>
      </footer>
    </div>
  )
}
