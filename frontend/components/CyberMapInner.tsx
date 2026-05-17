'use client';
import { useEffect, useRef, useState, useCallback } from 'react';
import { MapContainer, TileLayer, useMap } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';
import { ThreatTooltip, TooltipData } from './ThreatTooltip';

// ─── Country Coords [lat, lng] ────────────────────────────────────────────────
const COUNTRIES: Record<string, [number, number]> = {
  'United States': [39.5, -98.3],
  'China':         [35.9, 104.2],
  'Russia':        [61.5, 105.3],
  'India':         [20.6,  78.9],
  'Germany':       [51.2,  10.4],
  'UK':            [55.4,  -3.4],
  'Brazil':        [-14.2,-51.9],
  'Japan':         [36.2, 138.2],
  'North Korea':   [40.3, 127.5],
  'Iran':          [32.4,  53.7],
  'Ukraine':       [48.4,  31.2],
  'Australia':     [-25.3,133.8],
  'France':        [46.2,   2.2],
  'Canada':        [56.1,-106.3],
  'Nigeria':       [ 9.1,   8.7],
  'Pakistan':      [30.4,  69.3],
};
const COUNTRY_NAMES = Object.keys(COUNTRIES);

const ATTACK_TYPES = ['DDoS', 'BruteForce', 'PortScan', 'WebAttack', 'Ransomware', 'SQLi', 'MITM'];
const SEV_COLOR: Record<string, string> = {
  HIGH:   '#ff4444',
  MEDIUM: '#ff9900',
  LOW:    '#00f2ff',
};

interface Attack {
  id: string;
  originName: string;
  originCoord: [number, number];
  targetName: string;
  targetCoord: [number, number];
  type: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  color: string;
  progress: number;
  speed: number;
  phase: 'traveling' | 'impact' | 'done';
  impactRadius: number;
  riskScore: number;
  timestamp: string;
}

function makeAttack(override?: Partial<Attack>): Attack {
  const origins = COUNTRY_NAMES.filter(c => c !== 'United States');
  const targets = COUNTRY_NAMES;
  const originName = origins[Math.floor(Math.random() * origins.length)];
  let targetName = targets[Math.floor(Math.random() * targets.length)];
  if (targetName === originName) targetName = 'United States';
  const sevs: ('HIGH' | 'MEDIUM' | 'LOW')[] = ['HIGH', 'HIGH', 'MEDIUM', 'MEDIUM', 'MEDIUM', 'LOW'];
  const severity = sevs[Math.floor(Math.random() * sevs.length)];
  return {
    id: Math.random().toString(36).slice(2),
    originName,
    originCoord: COUNTRIES[originName],
    targetName,
    targetCoord: COUNTRIES[targetName],
    type: ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)],
    severity,
    color: SEV_COLOR[severity],
    progress: 0,
    speed: 0.003 + Math.random() * 0.004,
    phase: 'traveling',
    impactRadius: 0,
    riskScore: severity === 'HIGH' ? 70 + Math.floor(Math.random() * 30) : severity === 'MEDIUM' ? 35 + Math.floor(Math.random() * 35) : Math.floor(Math.random() * 35),
    timestamp: new Date().toISOString(),
    ...override,
  };
}

// ─── Canvas Overlay (must be inside MapContainer) ────────────────────────────
function AttackCanvas({ attacks, setAttacks, onTooltip }: {
  attacks: Attack[];
  setAttacks: React.Dispatch<React.SetStateAction<Attack[]>>;
  onTooltip: (d: TooltipData | null) => void;
}) {
  const map = useMap();
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const rafRef = useRef<number>(0);
  const attacksRef = useRef(attacks);
  const mouseRef = useRef({ x: 0, y: 0 });
  attacksRef.current = attacks;

  // Bezier sample
  const bezPt = (t: number, x1: number, y1: number, cx: number, cy: number, x2: number, y2: number) => ({
    x: (1-t)*(1-t)*x1 + 2*(1-t)*t*cx + t*t*x2,
    y: (1-t)*(1-t)*y1 + 2*(1-t)*t*cy + t*t*y2,
  });

  const getCtrlPt = (x1: number, y1: number, x2: number, y2: number) => ({
    cx: (x1 + x2) / 2,
    cy: Math.min(y1, y2) - Math.abs(x2 - x1) * 0.25 - 50,
  });

  const glowLine = (ctx: CanvasRenderingContext2D, color: string, width: number, blur: number) => {
    ctx.shadowColor = color;
    ctx.shadowBlur = blur;
    ctx.strokeStyle = color;
    ctx.lineWidth = width;
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const resize = () => {
      const c = map.getContainer();
      canvas.width = c.clientWidth;
      canvas.height = c.clientHeight;
    };
    resize();
    map.on('resize', resize);
    map.on('zoom move', () => { /* re-render next frame */ });

    const draw = () => {
      const ctx = canvas.getContext('2d');
      if (!ctx) return;
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      const cur = attacksRef.current;
      const updated: Attack[] = [];
      let tooltipSet = false;
      const mx = mouseRef.current.x, my = mouseRef.current.y;

      cur.forEach(atk => {
        const op = map.latLngToContainerPoint(atk.originCoord);
        const tp = map.latLngToContainerPoint(atk.targetCoord);
        const x1 = op.x, y1 = op.y, x2 = tp.x, y2 = tp.y;
        const { cx, cy } = getCtrlPt(x1, y1, x2, y2);
        const col = atk.color;

        // ── HEATMAP dot at origin ──
        const hg = ctx.createRadialGradient(x1, y1, 0, x1, y1, 30);
        hg.addColorStop(0, col + '22');
        hg.addColorStop(1, 'transparent');
        ctx.fillStyle = hg;
        ctx.beginPath();
        ctx.arc(x1, y1, 30, 0, Math.PI * 2);
        ctx.fill();

        // ── ORIGIN PULSE ──
        const pulse1 = (Date.now() % 2000) / 2000;
        ctx.beginPath();
        ctx.arc(x1, y1, 4 + pulse1 * 16, 0, Math.PI * 2);
        ctx.strokeStyle = col + Math.floor((1 - pulse1) * 180).toString(16).padStart(2, '0');
        ctx.shadowColor = col;
        ctx.shadowBlur = 8;
        ctx.lineWidth = 1;
        ctx.stroke();
        // Origin dot
        ctx.beginPath();
        ctx.arc(x1, y1, 4, 0, Math.PI * 2);
        ctx.fillStyle = col;
        ctx.shadowBlur = 15;
        ctx.fill();

        // ── ATTACK LINE (partial bezier) ──
        if (atk.phase === 'traveling') {
          ctx.beginPath();
          ctx.shadowColor = col;
          ctx.shadowBlur = 10;
          ctx.strokeStyle = col + 'bb';
          ctx.lineWidth = 1.5;
          ctx.moveTo(x1, y1);
          const steps = 40;
          for (let i = 1; i <= Math.floor(steps * atk.progress); i++) {
            const st = i / steps;
            const pt = bezPt(st, x1, y1, cx, cy, x2, y2);
            ctx.lineTo(pt.x, pt.y);
          }
          ctx.stroke();

          // Moving dot
          const pt = bezPt(atk.progress, x1, y1, cx, cy, x2, y2);
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, 3.5, 0, Math.PI * 2);
          ctx.fillStyle = '#fff';
          ctx.shadowColor = col;
          ctx.shadowBlur = 20;
          ctx.fill();

          // Tooltip check on moving dot
          if (!tooltipSet && Math.hypot(mx - pt.x, my - pt.y) < 14) {
            onTooltip({ x: mx, y: my, origin: atk.originName, target: atk.targetName, type: atk.type, risk: atk.riskScore, severity: atk.severity, color: col, timestamp: atk.timestamp });
            tooltipSet = true;
          }
        }

        // ── IMPACT ──
        if (atk.phase === 'impact') {
          // Full trail
          ctx.beginPath();
          glowLine(ctx, col + '44', 1, 6);
          ctx.moveTo(x1, y1);
          for (let i = 1; i <= 40; i++) {
            const pt = bezPt(i / 40, x1, y1, cx, cy, x2, y2);
            ctx.lineTo(pt.x, pt.y);
          }
          ctx.stroke();

          // Impact rings
          const alpha = Math.max(0, 1 - atk.impactRadius / 60);
          for (let ring = 1; ring <= 2; ring++) {
            ctx.beginPath();
            ctx.arc(x2, y2, atk.impactRadius * ring * 0.6, 0, Math.PI * 2);
            ctx.strokeStyle = col + Math.floor(alpha * 200 / ring).toString(16).padStart(2, '0');
            ctx.shadowColor = col;
            ctx.shadowBlur = 20;
            ctx.lineWidth = 2 / ring;
            ctx.stroke();
          }
          // Target dot
          ctx.beginPath();
          ctx.arc(x2, y2, 5, 0, Math.PI * 2);
          ctx.fillStyle = col;
          ctx.shadowBlur = 25;
          ctx.fill();

          // Tooltip check on target
          if (!tooltipSet && Math.hypot(mx - x2, my - y2) < 18) {
            onTooltip({ x: mx, y: my, origin: atk.originName, target: atk.targetName, type: atk.type, risk: atk.riskScore, severity: atk.severity, color: col, timestamp: atk.timestamp });
            tooltipSet = true;
          }
        }

        // ── Update state ──
        let next = { ...atk };
        if (atk.phase === 'traveling') {
          next.progress = Math.min(1, atk.progress + atk.speed);
          if (next.progress >= 1) next.phase = 'impact';
        } else if (atk.phase === 'impact') {
          next.impactRadius += 1.2;
          if (next.impactRadius > 65) next.phase = 'done';
        }
        if (next.phase !== 'done') updated.push(next);
      });

      if (!tooltipSet) onTooltip(null);
      setAttacks(updated);
      rafRef.current = requestAnimationFrame(draw);
    };

    rafRef.current = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(rafRef.current);
      map.off('resize', resize);
    };
  }, [map]);

  const handleMouse = useCallback((e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = canvasRef.current!.getBoundingClientRect();
    mouseRef.current = { x: e.clientX - rect.left, y: e.clientY - rect.top };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      onMouseMove={handleMouse}
      style={{ position: 'absolute', top: 0, left: 0, width: '100%', height: '100%', zIndex: 500, cursor: 'crosshair' }}
    />
  );
}

// ─── Main Inner Component ────────────────────────────────────────────────────
interface Props { activeLog: { label: string; risk_score: number; is_attack: boolean; ip?: string; timestamp: string } | null }

export default function CyberMapInner({ activeLog }: Props) {
  const [attacks, setAttacks] = useState<Attack[]>(() =>
    Array.from({ length: 5 }, () => ({ ...makeAttack(), progress: Math.random() * 0.6 }))
  );
  const [tooltip, setTooltip] = useState<TooltipData | null>(null);
  const wrapperRef = useRef<HTMLDivElement>(null);

  // Spawn new attacks periodically
  useEffect(() => {
    const iv = setInterval(() => {
      setAttacks(prev => {
        if (prev.length > 16) return prev;
        return [...prev, makeAttack()];
      });
    }, 2200);
    return () => clearInterval(iv);
  }, []);

  // Integrate real backend attack events
  useEffect(() => {
    if (!activeLog?.is_attack) return;
    const attackers = ['China', 'Russia', 'North Korea', 'Iran', 'Brazil', 'Nigeria', 'Pakistan'];
    const originName = attackers[Math.floor(Math.random() * attackers.length)];
    const sev: 'HIGH' | 'MEDIUM' | 'LOW' = activeLog.risk_score > 70 ? 'HIGH' : activeLog.risk_score > 40 ? 'MEDIUM' : 'LOW';
    setAttacks(prev => [...prev, makeAttack({
      originName,
      originCoord: COUNTRIES[originName],
      targetName: 'United States',
      targetCoord: COUNTRIES['United States'],
      type: activeLog.label || 'Unknown',
      severity: sev,
      color: SEV_COLOR[sev],
      riskScore: Math.round(activeLog.risk_score),
      timestamp: activeLog.timestamp,
    })]);
  }, [activeLog]);

  return (
    <div ref={wrapperRef} style={{ width: '100%', height: '100%', position: 'relative', background: '#060d1a' }}>
      <MapContainer
        center={[20, 10]}
        zoom={2}
        minZoom={2}
        maxZoom={6}
        zoomControl={false}
        attributionControl={false}
        style={{ width: '100%', height: '100%', background: '#060d1a' }}
      >
        <TileLayer
          url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
          subdomains="abcd"
        />
        <AttackCanvas attacks={attacks} setAttacks={setAttacks} onTooltip={setTooltip} />
      </MapContainer>

      {/* Tooltip */}
      <ThreatTooltip data={tooltip} />

      {/* Legend */}
      <div style={{
        position: 'absolute', bottom: 16, right: 16, zIndex: 1000,
        background: 'rgba(0,8,18,0.85)',
        border: '1px solid rgba(0,242,255,0.12)',
        borderRadius: '4px', padding: '10px 14px',
        fontFamily: 'monospace', backdropFilter: 'blur(8px)',
      }}>
        <div style={{ color: 'rgba(0,242,255,0.5)', fontSize: '8px', letterSpacing: '0.2em', marginBottom: '6px' }}>THREAT LEVEL</div>
        {[['#ff4444', 'HIGH'], ['#ff9900', 'MEDIUM'], ['#00f2ff', 'LOW']].map(([col, lbl]) => (
          <div key={lbl} style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '3px' }}>
            <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: col, boxShadow: `0 0 6px ${col}` }} />
            <span style={{ color: col, fontSize: '9px' }}>{lbl}</span>
          </div>
        ))}
      </div>

      {/* Live counter */}
      <div style={{
        position: 'absolute', top: 16, right: 16, zIndex: 1000,
        background: 'rgba(0,8,18,0.85)',
        border: '1px solid rgba(255,68,68,0.2)',
        borderRadius: '4px', padding: '6px 12px',
        display: 'flex', alignItems: 'center', gap: '8px',
        fontFamily: 'monospace', backdropFilter: 'blur(8px)',
      }}>
        <div style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#ff4444', boxShadow: '0 0 8px #ff4444', animation: 'pulse 1s infinite' }} />
        <span style={{ color: '#ff8888', fontSize: '10px', letterSpacing: '0.1em' }}>
          {attacks.filter(a => a.phase !== 'done').length} LIVE ATTACKS
        </span>
      </div>
    </div>
  );
}
