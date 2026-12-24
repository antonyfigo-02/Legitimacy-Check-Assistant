import React from 'react';
import { IncidentEvidenceView } from './IncidentEvidenceView';

export const ThreatAlertsView: React.FC = () => {
  return <IncidentEvidenceView initialTab="alerts" />;
};

export default ThreatAlertsView;
