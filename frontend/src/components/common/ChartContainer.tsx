import React from 'react';

export interface ChartContainerProps {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  legend?: React.ReactNode;
  className?: string;
  minHeight?: number;
}

export const ChartContainer: React.FC<ChartContainerProps> = ({
  title,
  subtitle,
  action,
  children,
  legend,
  className = '',
  minHeight = 280,
}) => {
  return (
    <div className={`ds-chart-container ${className}`}>
      <div className="ds-chart-header">
        <div className="ds-chart-header-text">
          <h3 className="ds-chart-title">{title}</h3>
          {subtitle && <p className="ds-chart-subtitle">{subtitle}</p>}
        </div>
        {action && <div className="ds-chart-action">{action}</div>}
      </div>

      <div className="ds-chart-viewport" style={{ minHeight }}>
        {children}
      </div>

      {legend && (
        <div className="ds-chart-legend">
          {legend}
        </div>
      )}
    </div>
  );
};

