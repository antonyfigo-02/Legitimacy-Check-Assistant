import React from 'react';
import { Card, CardHeader, CardBody } from '../common/Card';
import { Badge } from '../common/Badge';
import {
  BellRing,
  AlertTriangle,
  ShieldAlert,
  Info,
  CheckCircle2,
  ArrowRight
} from 'lucide-react';
import { ThreatAlertItem } from '../../types';

interface RecentAlertsListProps {
  alerts: ThreatAlertItem[];
  onViewAllAlerts?: () => void;
  onSelectAlert?: (alert: ThreatAlertItem) => void;
}

export const RecentAlertsList: React.FC<RecentAlertsListProps> = ({
  alerts,
  onViewAllAlerts,
  onSelectAlert,
}) => {
  const getSeverityIcon = (sev: string) => {
    switch (sev) {
      case 'critical':
        return <ShieldAlert size={16} className="text-critical" />;
      case 'warning':
        return <AlertTriangle size={16} className="text-warning" />;
      case 'info':
        return <Info size={16} className="text-info" />;
      default:
        return <CheckCircle2 size={16} className="text-safe" />;
    }
  };

  return (
    <Card className="recent-alerts-card">
      <CardHeader
        icon={<BellRing size={20} className="icon-blue" />}
        title="Active Threat Alerts"
        subtitle="Priority notifications requiring analyst review or user action"
        action={
          onViewAllAlerts && (
            <button className="text-action-link" onClick={onViewAllAlerts}>
              <span>All Alerts (3)</span>
              <ArrowRight size={14} />
            </button>
          )
        }
      />

      <CardBody>
        <div className="alerts-stack">
          {alerts.map((alert) => (
            <div
              key={alert.id}
              className={`alert-item-card alert-severity-${alert.severity} ${
                !alert.isRead ? 'alert-item-unread' : ''
              }`}
              onClick={() => onSelectAlert && onSelectAlert(alert)}
            >
              <div className="alert-item-header">
                <div className="alert-item-title-group">
                  {getSeverityIcon(alert.severity)}
                  <span className="alert-item-title">{alert.title}</span>
                </div>
                <div className="alert-item-meta">
                  <Badge variant={alert.severity} size="sm" dot>
                    {alert.severity.toUpperCase()}
                  </Badge>
                  <span className="alert-timestamp">{alert.timestamp}</span>
                </div>
              </div>

              <p className="alert-item-summary">{alert.summary}</p>

              <div className="alert-item-recommendation">
                <span className="rec-prefix">Recommended Action:</span>
                <span className="rec-text">{alert.recommendedAction}</span>
              </div>
            </div>
          ))}
        </div>
      </CardBody>
    </Card>
  );
};
