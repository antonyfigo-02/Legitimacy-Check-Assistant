import React from 'react';
import { Card, CardBody } from '../common/Card';
import { TrendingUp, TrendingDown, ArrowRight } from 'lucide-react';
import { SecurityMetric } from '../../types';

interface MetricStatCardProps {
  metric: SecurityMetric;
  icon: React.ReactNode;
  onClick?: () => void;
}

export const MetricStatCard: React.FC<MetricStatCardProps> = ({
  metric,
  icon,
  onClick,
}) => {
  const isClickable = Boolean(onClick);

  return (
    <Card
      className={`stat-card ${isClickable ? 'stat-card-clickable' : ''}`}
      onClick={onClick}
    >
      <CardBody>
        <div className="stat-card-top">
          <span className="stat-card-label">{metric.title}</span>
          <div className="stat-card-icon-wrapper">
            {icon}
          </div>
        </div>

        <div className="stat-card-value-row">
          <span className="stat-card-value">{metric.value}</span>

          {metric.changePercent !== undefined && (
            <div
              className={`stat-trend-tag ${
                metric.isPositiveChange ? 'trend-positive' : 'trend-negative'
              }`}
            >
              {metric.changePercent >= 0 ? (
                <TrendingUp size={13} />
              ) : (
                <TrendingDown size={13} />
              )}
              <span>
                {metric.changePercent > 0 ? `+${metric.changePercent}%` : `${metric.changePercent}%`}
              </span>
            </div>
          )}
        </div>

        <div className="stat-card-footer">
          <span className="stat-card-caption">{metric.caption}</span>
          {isClickable && (
            <ArrowRight size={13} className="stat-card-arrow" />
          )}
        </div>
      </CardBody>
    </Card>
  );
};

