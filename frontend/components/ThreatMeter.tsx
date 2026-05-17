// components/ThreatMeter.tsx
'use client';
import { PieChart, Pie, Cell } from 'recharts';

interface ThreatMeterProps {
  score: number;
  level: string;
}

export default function ThreatMeter({ score, level }: ThreatMeterProps) {
  const color = score >= 80 ? '#ef4444'
    : score >= 50 ? '#f59e0b'
      : '#22c55e';

  const data = [
    { value: score },
    { value: 100 - score }
  ];

  return (
    <div style={{
      background: '#111827',
      borderRadius: '10px',
      padding: '20px',
      textAlign: 'center',
      border: '1px solid #1e293b'
    }}>
      <p style={{
        color: '#64748b',
        fontSize: '11px',
        marginBottom: '8px',
        textTransform: 'uppercase',
        letterSpacing: '1px'
      }}>
        Live Risk Score
      </p>

      <div style={{ position: 'relative', display: 'inline-block' }}>
        <PieChart width={200} height={200}>
          <Pie
            data={data}
            cx={100}
            cy={100}
            innerRadius={65}
            outerRadius={85}
            startAngle={90}
            endAngle={-270}
            dataKey="value"
            strokeWidth={0}
          >
            <Cell fill={color} />
            <Cell fill="#1e293b" />
          </Pie>
        </PieChart>

        <div style={{
          position: 'absolute',
          top: '50%', left: '50%',
          transform: 'translate(-50%, -50%)',
          textAlign: 'center'
        }}>
          <div style={{
            fontSize: '36px',
            fontWeight: 700,
            color: color,
            fontFamily: 'monospace',
            lineHeight: 1
          }}>
            {score}
          </div>
          <div style={{ fontSize: '12px', color: '#64748b' }}>
            / 100
          </div>
        </div>
      </div>

      <div style={{
        marginTop: '12px',
        padding: '6px 16px',
        background: `${color}22`,
        border: `1px solid ${color}44`,
        borderRadius: '20px',
        display: 'inline-block',
        color: color,
        fontSize: '13px',
        fontWeight: 600,
        letterSpacing: '1px'
      }}>
        {level} THREAT
      </div>
    </div>
  );
}