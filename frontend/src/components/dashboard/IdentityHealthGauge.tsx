import React from 'react';
import { Card, CardHeader, CardBody } from '../common/Card';
import { Badge } from '../common/Badge';
import { RiskScoreIndicator } from '../common/RiskScoreIndicator';
import { Shield, AlertTriangle, ArrowRight } from 'lucide-react';
import { IdentityHealthScore } from '../../types';

interface IdentityHealthGaugeProps {
  health: IdentityHealthScore;
  onViewDetails?: () => void;
}

export const IdentityHealthGauge: React.FC<IdentityHealthGaugeProps> = ({
  health,
  onViewDetails,
}) => {
  return (
    <Card className="identity-health-card">
      <CardHeader
        icon={<Shield size={20} className="icon-blue" />}
        title="Identity Protection Health"
        subtitle="Holistic security posture across monitored credentials"
        action={
          <Badge variant="safe" size="sm" dot>
            Protected
          </Badge>
        }
      />

      <CardBody>
        <div className="health-score-layout">
          {/* Circular SVG Meter */}
          <div className="health-gauge-left">
            <RiskScoreIndicator
              score={health.score}
              variant="circular"
              size="lg"
              reverseColorLogic={true}
            />
            <div className="gauge-status-caption">
              <span className="gauge-status-title">Good Standing</span>
              <span className="gauge-status-sub">Updated {health.lastUpdated}</span>
            </div>
          </div>

          {/* Breakdown Stats */}
          <div className="health-gauge-right">
            <div className="health-breakdown-row">
              <div className="breakdown-stat">
                <div className="stat-bullet bullet-safe" />
                <div className="stat-text">
                  <span className="stat-count">{health.monitoredAssetsCount - health.exposedAssetsCount}</span>
                  <span className="stat-name">Protected Assets</span>
                </div>
              </div>

              <div className="breakdown-stat">
                <div className="stat-bullet bullet-critical" />
                <div className="stat-text">
                  <span className="stat-count">{health.exposedAssetsCount}</span>
                  <span className="stat-name">Exposed Identity</span>
                </div>
              </div>
            </div>

            <div className="health-advisory-box">
              <AlertTriangle size={15} className="advisory-icon" />
              <div className="advisory-content">
                <strong>1 credential vulnerability detected</strong>
                <p>Personal developer email found in 2024 credential dump. Remediation advised.</p>
              </div>
            </div>

            {onViewDetails && (
              <button className="text-action-link" onClick={onViewDetails}>
                <span>Manage Monitored Identities</span>
                <ArrowRight size={14} />
              </button>
            )}
          </div>
        </div>
      </CardBody>
    </Card>
  );
};
