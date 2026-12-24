import React from 'react';
import Counter from '../Counter';

interface AnimatedMetricProps {
  value: number | string | null | undefined;
  prefix?: string;
  suffix?: string;
  decimals?: number;
  duration?: number;
  fontSize?: number;
  fontWeight?: React.CSSProperties['fontWeight'];
  textColor?: string;
  className?: string;
  fallback?: string;
}

export const AnimatedMetric: React.FC<AnimatedMetricProps> = ({
  value,
  prefix = '',
  suffix = '',
  decimals = 0,
  duration = 1.0,
  fontSize = 24,
  fontWeight = 700,
  textColor,
  className = '',
  fallback = '—'
}) => {
  if (value === null || value === undefined || value === 'N/A' || isNaN(Number(value))) {
    return (
      <span
        className={`animated-metric-fallback ${className}`}
        style={{ fontSize, fontWeight, color: textColor || 'inherit' }}
      >
        {fallback}
      </span>
    );
  }

  const num = typeof value === 'number' ? value : parseFloat(String(value));

  return (
    <span className={`animated-metric-container ${className}`}>
      <Counter
        value={num}
        prefix={prefix}
        suffix={suffix}
        decimals={decimals}
        duration={duration}
        fontSize={fontSize}
        fontWeight={fontWeight}
        textColor={textColor}
      />
    </span>
  );
};

export default AnimatedMetric;

