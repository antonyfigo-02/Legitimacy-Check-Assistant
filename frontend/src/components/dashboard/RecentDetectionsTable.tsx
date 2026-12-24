import React from 'react';
import { Card, CardHeader, CardBody } from '../common/Card';
import { Badge } from '../common/Badge';
import { Table, TableColumn } from '../common/Table';
import { RiskScoreIndicator } from '../common/RiskScoreIndicator';
import {
  ShieldAlert,
  Link2,
  MessageSquare,
  Mail,
  Zap,
  ArrowRight,
  ExternalLink
} from 'lucide-react';
import { SecurityDetectionItem } from '../../types';

interface RecentDetectionsTableProps {
  detections: SecurityDetectionItem[];
  onSelectDetection?: (item: SecurityDetectionItem) => void;
  onViewAll?: () => void;
}

export const RecentDetectionsTable: React.FC<RecentDetectionsTableProps> = ({
  detections,
  onSelectDetection,
  onViewAll,
}) => {
  const getArtifactIcon = (type: string) => {
    switch (type) {
      case 'url':
        return <Link2 size={15} className="text-muted" />;
      case 'message':
        return <MessageSquare size={15} className="text-muted" />;
      case 'email':
        return <Mail size={15} className="text-muted" />;
      default:
        return <Zap size={15} className="text-muted" />;
    }
  };

  const columns: TableColumn<SecurityDetectionItem>[] = [
    {
      key: 'artifact',
      header: 'Scanned Artifact / Source',
      render: (item) => (
        <div className="detection-artifact-cell">
          <div className="artifact-icon-box">
            {getArtifactIcon(item.artifactType)}
          </div>
          <div className="artifact-details">
            <span className="artifact-preview" title={item.preview}>
              {item.preview}
            </span>
            <span className="artifact-source">Source: {item.source}</span>
          </div>
        </div>
      ),
    },
    {
      key: 'threatCategory',
      header: 'Classification',
      render: (item) => (
        <span className="threat-category-tag">
          {item.threatCategory}
        </span>
      ),
    },
    {
      key: 'riskScore',
      header: 'Risk Score',
      align: 'center',
      render: (item) => (
        <RiskScoreIndicator
          score={item.riskScore}
          variant="pill"
          size="sm"
          showLabel={false}
        />
      ),
    },
    {
      key: 'status',
      header: 'Disposition',
      align: 'center',
      render: (item) => {
        const variantMap: Record<string, 'critical' | 'warning' | 'safe' | 'neutral'> = {
          quarantined: 'critical',
          flagged: 'warning',
          resolved: 'safe',
          monitoring: 'neutral',
        };
        return (
          <Badge
            variant={variantMap[item.status] || 'neutral'}
            size="sm"
            dot
          >
            {item.status.toUpperCase()}
          </Badge>
        );
      },
    },
    {
      key: 'timestamp',
      header: 'Time',
      align: 'right',
      render: (item) => (
        <span className="timestamp-cell">{item.timestamp}</span>
      ),
    },
    {
      key: 'actions',
      header: '',
      align: 'right',
      render: (item) => (
        <button
          className="icon-action-btn"
          onClick={() => onSelectDetection && onSelectDetection(item)}
          title="Inspect Analysis"
          aria-label="Inspect Analysis"
        >
          <ExternalLink size={14} />
        </button>
      ),
    },
  ];

  return (
    <Card className="detections-card">
      <CardHeader
        icon={<ShieldAlert size={20} className="icon-blue" />}
        title="Recent Security Detections"
        subtitle="Latest ingested events evaluated across the detection engine"
        action={
          onViewAll && (
            <button className="text-action-link" onClick={onViewAll}>
              <span>View All Detections</span>
              <ArrowRight size={14} />
            </button>
          )
        }
      />

      <CardBody className="no-pad-table">
        <Table
          columns={columns}
          data={detections}
          keyExtractor={(item) => item.id}
          onRowClick={onSelectDetection}
        />
      </CardBody>
    </Card>
  );
};

