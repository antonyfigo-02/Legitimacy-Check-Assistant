import React, { useState } from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer
} from 'recharts';
import { Card, CardHeader, CardBody } from '../common/Card';
import { Activity } from 'lucide-react';
import { ThreatActivityDataPoint } from '../../types';

interface ThreatActivityChartProps {
  data: ThreatActivityDataPoint[];
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    value: number;
    name: string;
    color: string;
  }>;
  label?: string;
}

const CustomTooltip: React.FC<CustomTooltipProps> = ({ active, payload, label }) => {
  if (active && payload && payload.length) {
    return (
      <div className="custom-chart-tooltip">
        <div className="tooltip-header">{label}</div>
        <div className="tooltip-items">
          {payload.map((item, idx) => (
            <div key={idx} className="tooltip-row">
              <span className="tooltip-dot" style={{ backgroundColor: item.color }} />
              <span className="tooltip-label">{item.name}:</span>
              <span className="tooltip-value">{item.value}</span>
            </div>
          ))}
        </div>
      </div>
    );
  }
  return null;
};

export const ThreatActivityChart: React.FC<ThreatActivityChartProps> = ({ data }) => {
  const [timeframe, setTimeframe] = useState<'14d' | '7d'>('14d');

  const displayData = timeframe === '7d' ? data.slice(-7) : data;

  const totalScanned = displayData.reduce((acc, curr) => acc + curr.scanned, 0);
  const totalBlocked = displayData.reduce((acc, curr) => acc + curr.blocked, 0);

  return (
    <Card className="threat-chart-card">
      <CardHeader
        icon={<Activity size={20} className="icon-blue" />}
        title="Threat Analysis & Scan Activity"
        subtitle={`Total items analyzed: ${totalScanned.toLocaleString()} · Blocked: ${totalBlocked}`}
        action={
          <div className="chart-timeframe-toggle">
            <button
              className={`toggle-pill ${timeframe === '7d' ? 'active' : ''}`}
              onClick={() => setTimeframe('7d')}
            >
              7 Days
            </button>
            <button
              className={`toggle-pill ${timeframe === '14d' ? 'active' : ''}`}
              onClick={() => setTimeframe('14d')}
            >
              14 Days
            </button>
          </div>
        }
      />

      <CardBody>
        <div className="chart-container-inner" style={{ width: '100%', height: 260 }}>
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={displayData}
              margin={{ top: 10, right: 10, left: -20, bottom: 0 }}
            >
              <defs>
                <linearGradient id="scannedGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#175CD3" stopOpacity={0.2} />
                  <stop offset="95%" stopColor="#175CD3" stopOpacity={0.0} />
                </linearGradient>
                <linearGradient id="suspiciousGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#DC2626" stopOpacity={0.25} />
                  <stop offset="95%" stopColor="#DC2626" stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
              <XAxis
                dataKey="date"
                tickLine={false}
                axisLine={{ stroke: '#E2E8F0' }}
                tick={{ fill: '#64748B', fontSize: 12 }}
              />
              <YAxis
                tickLine={false}
                axisLine={false}
                tick={{ fill: '#64748B', fontSize: 12 }}
              />
              <Tooltip content={<CustomTooltip />} />
              <Area
                type="monotone"
                dataKey="scanned"
                name="Artifacts Scanned"
                stroke="#175CD3"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#scannedGradient)"
              />
              <Area
                type="monotone"
                dataKey="blocked"
                name="Threats Neutralized"
                stroke="#DC2626"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#suspiciousGradient)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-footer-legend">
          <div className="legend-item">
            <span className="legend-dot dot-blue" />
            <span className="legend-label">Artifacts Scanned (API / Webhook / Gateway)</span>
          </div>
          <div className="legend-item">
            <span className="legend-dot dot-red" />
            <span className="legend-label">Malicious / Phishing Threats Blocked</span>
          </div>
        </div>
      </CardBody>
    </Card>
  );
};
