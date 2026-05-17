// components/StatCard.tsx
interface StatCardProps {
  title: string;
  value: string | number;
  color: string;
  subtitle?: string;
}

export default function StatCard({ title, value, color, subtitle }: StatCardProps) {
  return (
    <div style={{
      background: '#111827',
      border: `1px solid ${color}33`,
      borderLeft: `4px solid ${color}`,
      borderRadius: '10px',
      padding: '20px',
    }}>
      <p style={{
        color: '#64748b',
        fontSize: '11px',
        margin: '0 0 8px',
        textTransform: 'uppercase',
        letterSpacing: '1px'
      }}>
        {title}
      </p>
      <p style={{
        color: color,
        fontSize: '32px',
        fontWeight: 700,
        margin: '0 0 4px',
        fontFamily: 'monospace'
      }}>
        {value}
      </p>
      {subtitle && (
        <p style={{ color: '#475569', fontSize: '12px', margin: 0 }}>
          {subtitle}
        </p>
      )}
    </div>
  );
}