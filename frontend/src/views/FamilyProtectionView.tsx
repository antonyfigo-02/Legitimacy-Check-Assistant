import React, { useState } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Modal } from '../components/common/Modal';
import PageTransition from '../components/common/PageTransition';
import SpotlightCard from '../components/SpotlightCard';
import {
  Users,
  UserPlus,
  Heart,
  Trash2
} from 'lucide-react';
import { FamilyMemberProfile } from '../types';
import { mockFamilyMembers } from '../data/mockData';

export const FamilyProtectionView: React.FC = () => {
  const [members, setMembers] = useState<FamilyMemberProfile[]>(mockFamilyMembers);
  const [isInviteModalOpen, setIsInviteModalOpen] = useState<boolean>(false);
  const [inviteName, setInviteName] = useState<string>('');
  const [inviteRelationship, setInviteRelationship] = useState<FamilyMemberProfile['relationship']>('Teen');
  const [inviteTier, setInviteTier] = useState<FamilyMemberProfile['permissionTier']>('Protected Child');

  const handleAddMember = () => {
    if (!inviteName.trim()) return;
    const newMember: FamilyMemberProfile = {
      id: `fam-${Date.now()}`,
      name: inviteName,
      relationship: inviteRelationship,
      avatarInitials: inviteName
        .split(' ')
        .map((n) => n[0])
        .join('')
        .toUpperCase()
        .slice(0, 2),
      permissionTier: inviteTier,
      healthScore: 90,
      activeAlertsCount: 0,
      lastAuditDate: 'Pending Acceptance',
      consentGranted: true,
    };
    setMembers([...members, newMember]);
    setInviteName('');
    setIsInviteModalOpen(false);
  };

  const handleRemoveMember = (id: string) => {
    setMembers(members.filter((m) => m.id !== id));
  };

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-family">
        <div className="module-meta-group">
          <Badge variant="primary" size="md">Module 13</Badge>
          <span className="module-workflow-tag">PROTECT & EXTEND</span>
          <span className="module-status-tag">Demonstration Sandbox</span>
        </div>
        <h1 className="page-heading">Family Digital Identity Protection Hub</h1>
        <p className="page-subheading">
          Coordinated identity defense for family circles. Features consent-based permission tiers,
          transparent security alerts, and anti-smishing shields. Covert surveillance is strictly prohibited.
        </p>
      </div>

      {/* Transparent Consent Policy */}
      <div className="consent-gate-card">
        <div className="consent-gate-icon">
          <Heart size={20} className="icon-blue" />
        </div>
        <div className="consent-gate-content">
          <strong>Mutual Consent & Privacy Shield (Demonstration Sandbox · Milestone 15 Scheduled)</strong>
          <p>
            Family protection provides aggregated defensive alerts and scam warnings with transparent permissions.
            Individual member private communications and browsing logs are strictly inaccessible to other family members.
            <em> Note: This view operates as an interactive frontend preview; multi-account database synchronization is scheduled for Milestone 15.</em>
          </p>
        </div>
      </div>

      {/* Family Members Grid */}
      <Card>
        <CardHeader
          icon={<Users size={20} className="icon-blue" />}
          title={`Family Protection Network (${members.length} Members)`}
          subtitle="Monitored accounts with configured protective boundaries"
          action={
            <Button
              variant="primary"
              size="sm"
              icon={<UserPlus size={15} />}
              onClick={() => setIsInviteModalOpen(true)}
            >
              Add Family Member
            </Button>
          }
        />

        <CardBody>
          <div className="family-members-grid">
            {members.map((member) => (
              <SpotlightCard
                key={member.id}
                className="family-member-card"
                spotlightColor="rgba(121, 82, 214, 0.12)"
              >
                <div className="family-card-header">
                  <div className="avatar-circle">{member.avatarInitials}</div>
                  <div className="family-member-info">
                    <span className="family-member-name">{member.name}</span>
                    <span className="family-member-rel">{member.relationship}</span>
                  </div>
                  {member.relationship !== 'Self' && (
                    <button
                      className="icon-action-btn"
                      onClick={() => handleRemoveMember(member.id)}
                      title="Remove Member"
                      aria-label="Remove Member"
                    >
                      <Trash2 size={14} className="text-muted" />
                    </button>
                  )}
                </div>

                <div className="family-tier-badge-row">
                  <span className="tier-tag">{member.permissionTier}</span>
                  <Badge variant={member.activeAlertsCount > 0 ? 'warning' : 'safe'} size="sm">
                    {member.activeAlertsCount > 0 ? `${member.activeAlertsCount} Alerts` : 'Optimal'}
                  </Badge>
                </div>

                <div className="family-metrics-row">
                  <div className="family-metric">
                    <span className="fam-metric-label">Health Score:</span>
                    <strong className="text-navy">{member.healthScore}/100</strong>
                  </div>
                  <div className="family-metric">
                    <span className="fam-metric-label">Consent:</span>
                    <span className="text-safe font-bold">Verified</span>
                  </div>
                </div>
              </SpotlightCard>
            ))}
          </div>
        </CardBody>
      </Card>

      {/* Add Family Member Modal */}
      <Modal
        isOpen={isInviteModalOpen}
        onClose={() => setIsInviteModalOpen(false)}
        title="Invite Family Member"
        subtitle="Send an invitation link with mutually agreed protective boundaries"
        footer={
          <div className="modal-footer-buttons">
            <Button variant="outline" size="sm" onClick={() => setIsInviteModalOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" size="sm" onClick={handleAddMember} disabled={!inviteName.trim()}>
              Send Protection Invitation
            </Button>
          </div>
        }
      >
        <div className="family-invite-form">
          <div className="ds-form-group">
            <label className="ds-label">Member Full Name:</label>
            <input
              type="text"
              className="ds-input"
              value={inviteName}
              onChange={(e) => setInviteName(e.target.value)}
              placeholder="e.g. Eleanor Vance"
            />
          </div>

          <div className="ds-form-group">
            <label className="ds-label">Family Relationship:</label>
            <select
              className="ds-input"
              value={inviteRelationship}
              onChange={(e) => setInviteRelationship(e.target.value as FamilyMemberProfile['relationship'])}
            >
              <option value="Spouse">Spouse</option>
              <option value="Teen">Teen</option>
              <option value="Child">Child</option>
              <option value="Elderly Parent">Elderly Parent</option>
            </select>
          </div>

          <div className="ds-form-group">
            <label className="ds-label">Protection Tier:</label>
            <select
              className="ds-input"
              value={inviteTier}
              onChange={(e) => setInviteTier(e.target.value as FamilyMemberProfile['permissionTier'])}
            >
              <option value="Monitored Account">Monitored Account (Standard Exposure Alerts)</option>
              <option value="Protected Child">Protected Child (Strict Smishing & Link Filtering)</option>
              <option value="Senior Shield">Senior Shield (Aggressive Impersonation & Scam Defense)</option>
            </select>
          </div>
        </div>
      </Modal>
    </PageTransition>
  );
};
