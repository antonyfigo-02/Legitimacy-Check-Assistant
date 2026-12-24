import React from 'react';
import { UnifiedRiskView } from './UnifiedRiskView';
import { NavigationItemKey } from '../types';

interface RiskAssessmentViewProps {
  onNavigate?: (tab: NavigationItemKey) => void;
}

/**
 * IDGuard Module 09 — Unified Explainable AI Risk Assessment View.
 * Wraps UnifiedRiskView for backward-compatible routing in App.tsx.
 */
export const RiskAssessmentView: React.FC<RiskAssessmentViewProps> = ({ onNavigate }) => {
  return <UnifiedRiskView onNavigate={onNavigate} />;
};

export default RiskAssessmentView;
