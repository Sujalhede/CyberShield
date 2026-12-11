'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { api } from '@/lib/api';
import { extractErrorMessage } from '@/lib/types';

const NAV_ITEMS = [
  { href: '/dashboard', label: 'Overview', icon: 'dashboard' },
  { href: '/incidents', label: 'Incidents', icon: 'crisis_alert' },
  { href: '/assets', label: 'Assets', icon: 'devices' },
  { href: '/replay', label: 'Replay & Benchmarks', icon: 'science' },
  { href: '/health', label: 'Detector Health', icon: 'monitor_heart' },
];

export interface UserSession {
  email: string;
  role: string;
}

export default function AppShell({
  children,
  title,
  subtitle,
  onDemoSeeded,
}: {
  children: React.ReactNode;
  title: string;
  subtitle?: string;
  onDemoSeeded?: (res: Record<string, unknown>) => void;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<UserSession | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [healthBanner, setHealthBanner] = useState<string | null>(null);
  const [seeding, setSeeding] = useState(false);
  const [seedMessage, setSeedMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const check = async () => {
      const token = typeof window !== 'undefined' ? localStorage.getItem('token') : null;
      if (!token) {
        router.replace('/login');
        return;
      }
      try {
        const me = await api.getMe();
        if (!active) return;
        setUser(me);
        setAuthChecked(true);
        try {
          const h = await api.getDetectorHealth();
          if (!active) return;
          if (h.status === 'unavailable') {
            setHealthBanner('ML Detector Unavailable — predictions fail closed rather than returning benign.');
          } else if (h.incomplete_evidence && h.warnings?.length) {
            setHealthBanner(h.warnings[0]);
          } else {
            setHealthBanner(null);
          }
        } catch {
          if (active) setHealthBanner('Unable to query Detector Health endpoint.');
        }
      } catch {
        if (typeof window !== 'undefined') localStorage.removeItem('token');
        router.replace('/login');
      }
    };
    check();
    return () => {
      active = false;
    };
  }, [router]);

  const handleLogout = () => {
    if (typeof window !== 'undefined') localStorage.removeItem('token');
    router.push('/login');
  };

  const handleSeedCollegeLab = async () => {
    setSeeding(true);
    setSeedMessage(null);
    try {
      const res = await api.seedCollegeLabDemo();
      setSeedMessage(
        `Seeded College Lab demo (${res.total_demo_events} events, Lab-PC-14 Incident #${res.lab_pc_14_incident_id ?? 'N/A'})`
      );
      if (onDemoSeeded) onDemoSeeded(res);
    } catch (err: unknown) {
      setSeedMessage(extractErrorMessage(err, 'Failed to seed College Lab demo (requires analyst/admin role)'));
    } finally {
      setSeeding(false);
    }
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-[#04070d] text-white flex flex-col items-center justify-center gap-3 font-mono">
        <div className="w-8 h-8 border-2 border-[#00f2ff]/20 border-t-[#00f2ff] rounded-full animate-spin" />
        <p className="text-xs tracking-widest text-[#00f2ff]/70">VERIFYING OPERATIVE SESSION...</p>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#04070d] text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="border-b border-cyan-500/15 bg-[#070b14]/95 backdrop-blur-md sticky top-0 z-40">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <Link href="/" className="flex items-center gap-2 text-white hover:text-[#00f2ff] transition-colors">
              <span className="material-symbols-outlined text-[#00f2ff]" style={{ fontVariationSettings: "'FILL' 1" }}>
                shield
              </span>
              <span className="font-mono font-bold tracking-wider text-sm">CYBERSHIELD</span>
            </Link>

            <nav className="flex flex-wrap items-center gap-1">
              {NAV_ITEMS.map((item) => {
                const active = pathname === item.href || (item.href !== '/dashboard' && pathname.startsWith(item.href + '/'));
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md font-mono text-xs transition-colors ${
                      active
                        ? 'bg-cyan-500/15 text-[#00f2ff] border border-cyan-400/35'
                        : 'text-slate-400 hover:text-white hover:bg-white/5 border border-transparent'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[15px]">{item.icon}</span>
                    <span>{item.label}</span>
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            {user?.role !== 'viewer' && (
              <button
                onClick={handleSeedCollegeLab}
                disabled={seeding}
                className="px-3 py-1.5 rounded border border-purple-400/40 bg-purple-500/10 text-purple-300 hover:bg-purple-500/20 font-mono text-[11px] disabled:opacity-50"
              >
                {seeding ? 'Seeding...' : 'Seed College Lab Demo'}
              </button>
            )}

            <div className="flex items-center gap-2 px-2.5 py-1 rounded bg-white/5 border border-white/10 font-mono text-[11px]">
              <span className="text-slate-300 truncate max-w-[160px]">{user?.email}</span>
              <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-[#00f2ff] uppercase text-[9px]">
                {user?.role}
              </span>
            </div>

            <button
              onClick={handleLogout}
              className="px-2.5 py-1.5 rounded border border-white/10 text-slate-400 hover:text-white hover:border-white/30 font-mono text-[11px]"
            >
              Logout
            </button>
          </div>
        </div>
      </header>

      {/* Banners */}
      {healthBanner && (
        <div className="bg-amber-500/10 border-b border-amber-500/30 px-6 py-2 text-xs font-mono text-amber-300 flex items-center justify-between max-w-full">
          <div className="max-w-[1440px] mx-auto w-full flex items-center justify-between gap-4">
            <span>⚠ {healthBanner}</span>
            <Link href="/health" className="underline text-amber-200 hover:text-white">
              Inspect Detector Health →
            </Link>
          </div>
        </div>
      )}

      {seedMessage && (
        <div className="bg-purple-500/10 border-b border-purple-500/30 px-6 py-2 text-xs font-mono text-purple-200">
          <div className="max-w-[1440px] mx-auto flex items-center justify-between">
            <span>{seedMessage}</span>
            <Link href="/incidents" className="underline text-purple-100 hover:text-white">
              View Incidents →
            </Link>
          </div>
        </div>
      )}

      {/* Page Heading */}
      <div className="max-w-[1440px] w-full mx-auto px-4 sm:px-6 pt-6 pb-2">
        <h1 className="text-xl font-bold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="text-xs font-mono text-slate-400 mt-1">{subtitle}</p>}
      </div>

      {/* Main Content */}
      <main className="max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-4 flex-1">{children}</main>
    </div>
  );
}
