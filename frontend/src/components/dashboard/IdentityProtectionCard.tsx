import React from 'react';
import { Card, CardHeader, CardBody } from '../common/Card';
import {
  Fingerprint,
  Mail,
  Globe,
  Smartphone,
  UserCheck,
  AlertCircle,
  CheckCircle2,
  ArrowRight
} from 'lucide-react';
import { MonitoredIdentityAsset } from '../../types';

interface IdentityProtectionCardProps {
  assets: MonitoredIdentityAsset[];
  onManageIdentities?: () => void;
}

export const IdentityProtectionCard: React.FC<IdentityProtectionCardProps> = ({
  assets,
  onManageIdentities,
}) => {
  const getAssetIcon = (type: string) => {
    switch (type) {
      case 'email':
        return <Mail size={16} className="icon-blue" />;
      case 'domain':
        return <Globe size={16} className="icon-blue" />;
      case 'phone_masked':
        return <Smartphone size={16} className="icon-blue" />;
      default:
        return <UserCheck size={16} className="icon-blue" />;
    }
  };

  return (
    <Card className="identity-protection-card">
      <CardHeader
        icon={<Fingerprint size={20} className="icon-blue" />}
        title="Identity Protection Status"
        subtitle="Monitored indicators tracked against credential exposure databases"
        action={
          onManageIdentities && (
            <button className="text-action-link" onClick={onManageIdentities}>
              <span>Manage Assets</span>
              <ArrowRight size={14} />
            </button>
          )
        }
      />

      <CardBody>
        <div className="monitored-assets-list">
          {assets.map((asset) => {
            const isExposed = asset.status === 'exposed';
            return (
              <div key={asset.id} className={`monitored-asset-row ${isExposed ? 'asset-row-exposed' : ''}`}>
                <div className="asset-icon-box">
                  {getAssetIcon(asset.type)}
                </div>

                <div className="asset-primary-info">
                  <div className="asset-value-row">
                    <span className="asset-value">{asset.value}</span>
                    <span className="asset-label-tag">{asset.label}</span>
                  </div>
                  <span className="asset-last-checked">Last audited {asset.lastChecked}</span>
                </div>

                <div className="asset-status-col">
                  {isExposed ? (
                    <div className="exposure-tag-badge">
                      <AlertCircle size={14} />
                      <span>{asset.exposuresCount} Breaches Detected</span>
                    </div>
                  ) : (
                    <div className="protected-tag-badge">
                      <CheckCircle2 size={14} />
                      <span>Protected</span>
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </CardBody>
    </Card>
  );
};
