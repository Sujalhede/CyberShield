'use client';

import React, { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { api } from '@/lib/api';
import { extractErrorMessage } from '@/lib/types';

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const [isSignup, setIsSignup] = useState(params.get('signup') === 'true');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<'analyst' | 'viewer'>('analyst');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setIsSignup(params.get('signup') === 'true');
  }, [params]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      if (isSignup) {
        await api.signup(email, password, role);
        setNotice('Account created! Signing you in...');
      }
      const res = await api.login(email, password);
      if (typeof window !== 'undefined' && res.access_token) {
        localStorage.setItem('token', res.access_token);
      }
      router.push('/dashboard');
    } catch (err: unknown) {
      setError(
        extractErrorMessage(
          err,
          'Authentication failed. Check your credentials and password length (min 12 chars).'
        )
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#04070d] text-white flex items-center justify-center p-6">
      <div className="w-full max-w-md glass-panel rounded-xl p-8 border border-cyan-500/20">
        <div className="flex items-center justify-between mb-6">
          <Link href="/" className="flex items-center gap-2 text-[#00f2ff]">
            <span className="material-symbols-outlined">shield</span>
            <span className="font-mono font-bold tracking-wider">CYBERSHIELD</span>
          </Link>
          <span className="font-mono text-[10px] uppercase tracking-widest text-slate-400">
            {isSignup ? 'Register Operative' : 'Operative Sign In'}
          </span>
        </div>

        <h1 className="text-2xl font-bold mb-2">
          {isSignup ? 'Create Investigation Account' : 'Access Threat Workspace'}
        </h1>
        <p className="text-xs font-mono text-slate-400 mb-6">
          {isSignup
            ? 'Minimum 12-character password required. Choose Analyst (full investigation) or Viewer (read-only).'
            : 'Authenticate with your CyberShield account to investigate incidents and run benchmarks.'}
        </p>

        {error && (
          <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-red-300 font-mono text-xs">
            {error}
          </div>
        )}
        {notice && (
          <div className="mb-4 p-3 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-xs">
            {notice}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block font-mono text-[11px] text-slate-400 mb-1.5">EMAIL</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@college.edu"
              className="w-full px-3 py-2.5 rounded bg-black/50 border border-white/15 focus:border-[#00f2ff] outline-none font-mono text-sm"
            />
          </div>

          <div>
            <label className="block font-mono text-[11px] text-slate-400 mb-1.5">PASSWORD</label>
            <input
              type="password"
              required
              minLength={isSignup ? 12 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              className="w-full px-3 py-2.5 rounded bg-black/50 border border-white/15 focus:border-[#00f2ff] outline-none font-mono text-sm"
            />
          </div>

          {isSignup && (
            <div>
              <label className="block font-mono text-[11px] text-slate-400 mb-1.5">ROLE</label>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value as 'analyst' | 'viewer')}
                className="w-full px-3 py-2.5 rounded bg-black/50 border border-white/15 focus:border-[#00f2ff] outline-none font-mono text-sm"
              >
                <option value="analyst">Analyst (Investigate, Import, Simulated Response)</option>
                <option value="viewer">Viewer (Read-Only Access)</option>
              </select>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded bg-[#00f2ff] text-black font-mono font-bold text-sm hover:opacity-90 disabled:opacity-50"
          >
            {loading ? 'Authenticating...' : isSignup ? 'Create Account & Enter' : 'Sign In'}
          </button>
        </form>

        <div className="mt-6 pt-4 border-t border-white/10 text-center font-mono text-xs text-slate-400">
          {isSignup ? (
            <button onClick={() => setIsSignup(false)} className="text-[#00f2ff] hover:underline">
              Already have an account? Sign in
            </button>
          ) : (
            <button onClick={() => setIsSignup(true)} className="text-[#00f2ff] hover:underline">
              Need an account? Register operative
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#04070d]" />}>
      <LoginForm />
    </Suspense>
  );
}
