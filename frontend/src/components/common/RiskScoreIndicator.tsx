import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldAlert } from 'lucide-react';

export interface RiskScoreIndicatorProps {
  score: number; // 0 - 100
  variant?: 'circular' | 'bar' | 'pill';
  size?: 'sm' | 'md' | 'lg';
  showLabel?: boolean;
  reverseColorLogic?: boolean; // If true, higher score is safer (e.g. Health Score where 100 is best)
}

export const RiskScoreIndicator: React.FC<RiskScoreIndicatorProps> = ({
  score,
  variant = 'pill',
  size = 'md',
  showLabel = true,
  reverseColorLogic = false,
}) => {
  // Normalize score
  const safeScore = Math.max(0, Math.min(100, Math.round(score)));

  // Determine severity tier
  // Normal logic: High score = High Risk (e.g. Threat detection risk)
  // Reverse logic: High score = High Safety (e.g. Identity Health score)
  let severity: 'safe' | 'warning' | 'critical';
  if (reverseColorLogic) {
    if (safeScore >= 80) severity = 'safe';
    else if (safeScore >= 50) severity = 'warning';
    else severity = 'critical';
  } else {
    if (safeScore <= 30) severity = 'safe';
    else if (safeScore <= 70) severity = 'warning';
    else severity = 'critical';
  }

  const colorMap = {
    safe: '#16A34A',
    warning: '#D97706',
    critical: '#DC2626',
  };

  const labelMap = {
    safe: reverseColorLogic ? 'Optimal' : 'Low Risk',
    warning: reverseColorLogic ? 'Moderate' : 'Medium Risk',
    critical: reverseColorLogic ? 'At Risk' : 'Critical Threat',
  };

  const strokeColor = colorMap[severity];

  if (variant === 'circular') {
    const radius = size === 'lg' ? 44 : size === 'md' ? 34 : 24;
    const strokeWidth = size === 'lg' ? 7 : size === 'md' ? 5 : 4;
    const circumference = 2 * Math.PI * radius;
    const strokeDashoffset = circumference - (safeScore / 100) * circumference;
    const svgSize = (radius + strokeWidth) * 2;

    return (
      <div className={`ds-risk-circular ds-risk-${size}`}>
        <svg width={svgSize} height={svgSize} className="ds-risk-svg">
          <circle
            cx={svgSize / 2}
            cy={svgSize / 2}
            r={radius}
            fill="none"
            stroke="#E2E8F0"
            strokeWidth={strokeWidth}
          />
          <circle
            cx={svgSize / 2}
            cy={svgSize / 2}
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            transform={`rotate(-90 ${svgSize / 2} ${svgSize / 2})`}
            style={{ transition: 'stroke-dashoffset 0.8s ease' }}
          />
        </svg>
        <div className="ds-risk-circular-text">
          <span className="ds-risk-number">{safeScore}</span>
          {showLabel && <span className="ds-risk-max">/100</span>}
        </div>
      </div>
    );
  }

  if (variant === 'bar') {
    return (
      <div className={`ds-risk-bar-wrapper ds-risk-${size}`}>
        <div className="ds-risk-bar-header">
          <span className="ds-risk-bar-score" style={{ color: strokeColor }}>
            Score: {safeScore}/100
          </span>
          {showLabel && (
            <span className={`ds-risk-bar-label ds-text-${severity}`}>
              {labelMap[severity]}
            </span>
          )}
        </div>
        <div className="ds-risk-bar-track">
          <div
            className={`ds-risk-bar-fill ds-bg-${severity}`}
            style={{ width: `${safeScore}%` }}
          />
        </div>
      </div>
    );
  }

  // Default: Pill variant
  return (
    <span className={`ds-risk-pill ds-risk-pill-${severity} ds-risk-${size}`}>
      {severity === 'safe' && <ShieldCheck size={14} />}
      {severity === 'warning' && <AlertTriangle size={14} />}
      {severity === 'critical' && <ShieldAlert size={14} />}
      <span className="ds-risk-pill-score">{safeScore}/100</span>
      {showLabel && <span className="ds-risk-pill-label">· {labelMap[severity]}</span>}
    </span>
  );
};

