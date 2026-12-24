import React from 'react';
import {
  Shield,
  LayoutDashboard,
  FileCheck,
  ScanFace,
  Video,
  Link2,
  Fingerprint,
  CreditCard,
  Lock,
  EyeOff,
  BarChart3,
  BellRing,
  Archive,
  FileText,
  Users,
  Settings,
  Activity,
  X,
  ChevronRight
} from 'lucide-react';
import { NavigationItemKey } from '../../types';
import WarmTooltip from '../WarmTooltip';

interface SidebarProps {
  activeTab: NavigationItemKey;
  onSelectTab: (tab: NavigationItemKey) => void;
  isBackendConnected: boolean;
  isCollapsed?: boolean;
  onToggleCollapse?: () => void;
  isOpenMobile?: boolean;
  onCloseMobile?: () => void;
  unreadAlertsCount?: number;
  activeCriticalCount?: number;
  openIncidentsCount?: number;
}

interface NavItemConfig {
  key: NavigationItemKey;
  label: string;
  icon: React.ReactNode;
  badge?: string | number;
  badgeVariant?: 'critical' | 'warning' | 'primary' | 'safe';
  isLive?: boolean;
}

interface NavSection {
  title: string;
  items: NavItemConfig[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelectTab,
  isBackendConnected,
  isCollapsed = false,
  onToggleCollapse,
  isOpenMobile = false,
  onCloseMobile,
  unreadAlertsCount = 0,
  activeCriticalCount = 0,
  openIncidentsCount = 0,
}) => {
  const sections: NavSection[] = [
    {
      title: 'OVERVIEW',
      items: [
        {
          key: 'dashboard',
          label: 'Dashboard',
          icon: <LayoutDashboard size={17} />,
        },
      ],
    },
    {
      title: 'IDENTITY VERIFICATION',
      items: [
        {
          key: 'document-verification',
          label: 'Document Verification',
          icon: <FileCheck size={17} />,
        },
        {
          key: 'face-verification',
          label: 'Face Verification',
          icon: <ScanFace size={17} />,
        },
        {
          key: 'deepfake-detection',
          label: 'Deepfake Detection',
          icon: <Video size={17} />,
          badge: 'AI',
          badgeVariant: 'primary',
        },
      ],
    },
    {
      title: 'THREAT DETECTION',
      items: [
        {
          key: 'phishing-detection',
          label: 'Phishing Detection',
          icon: <Link2 size={17} />,
        },
        {
          key: 'identity-theft',
          label: 'Identity Theft',
          icon: <Fingerprint size={17} />,
        },
        {
          key: 'payment-fraud',
          label: 'Payment Fraud',
          icon: <CreditCard size={17} />,
        },
      ],
    },
    {
      title: 'ACCOUNT & PRIVACY',
      items: [
        {
          key: 'account-security',
          label: 'Account Security',
          icon: <Lock size={17} />,
        },
        {
          key: 'privacy-protection',
          label: 'Privacy Protection',
          icon: <EyeOff size={17} />,
        },
      ],
    },
    {
      title: 'INTELLIGENCE & RESPONSE',
      items: [
        {
          key: 'ai-risk-assessment',
          label: 'AI Risk Assessment',
          icon: <BarChart3 size={17} />,
        },
        {
          key: 'threat-alerts',
          label: 'Threat Alerts',
          icon: <BellRing size={17} />,
          badge: unreadAlertsCount > 0 ? unreadAlertsCount : undefined,
          badgeVariant: activeCriticalCount > 0 ? 'critical' : 'warning',
        },
        {
          key: 'incident-management',
          label: 'Incident Management',
          icon: <Archive size={17} />,
          badge: openIncidentsCount > 0 ? openIncidentsCount : undefined,
          badgeVariant: 'warning',
        },
        {
          key: 'evidence-reports',
          label: 'Evidence Reports',
          icon: <FileText size={17} />,
        },
      ],
    },
    {
      title: 'PERSONAL PROTECTION',
      items: [
        {
          key: 'family-protection',
          label: 'Family Protection',
          icon: <Users size={17} />,
        },
      ],
    },
    {
      title: 'SETTINGS',
      items: [
        {
          key: 'account-settings',
          label: 'Account Settings',
          icon: <Settings size={17} />,
        },
        {
          key: 'system-status',
          label: 'System Status',
          icon: <Activity size={17} />,
          isLive: true,
        },
      ],
    },
  ];

  const handleItemClick = (key: NavigationItemKey) => {
    onSelectTab(key);
    if (isOpenMobile && onCloseMobile) {
      onCloseMobile();
    }
  };

  const handleSidebarClose = () => {
    if (isOpenMobile && onCloseMobile) {
      onCloseMobile();
    } else if (onToggleCollapse) {
      onToggleCollapse();
    }
  };

  return (
    <>
      {isOpenMobile && (
        <div
          className="sidebar-backdrop"
          onClick={onCloseMobile}
          role="presentation"
          aria-hidden="true"
        />
      )}

      <aside
        className={`app-sidebar ${isCollapsed ? 'app-sidebar-collapsed' : ''} ${isOpenMobile ? 'app-sidebar-mobile-open' : ''}`}
        aria-label="Application Navigation"
        aria-expanded={isOpenMobile ? true : !isCollapsed}
      >
        {/* Brand Header */}
        <div className="sidebar-brand">
          <div
            className="brand-logo-container"
            onClick={isCollapsed && onToggleCollapse ? onToggleCollapse : undefined}
            style={{ cursor: isCollapsed ? 'pointer' : 'default' }}
            title={isCollapsed ? 'Click to expand sidebar' : 'IDGuard'}
          >
            <Shield className="brand-icon" size={22} />
          </div>

          {!isCollapsed && (
            <div className="brand-text">
              <div className="brand-title">IDGuard</div>
              <div className="brand-subtitle">Identity Verification & AI</div>
            </div>
          )}

          {/* Action button: On mobile closes drawer; on desktop expanded collapses sidebar; on desktop collapsed expands sidebar */}
          {!isCollapsed ? (
            <button
              className="sidebar-close-btn"
              onClick={handleSidebarClose}
              aria-label={isOpenMobile ? 'Close navigation drawer' : 'Collapse sidebar'}
              title={isOpenMobile ? 'Close menu' : 'Collapse sidebar'}
            >
              <X size={18} />
            </button>
          ) : (
            <button
              className="sidebar-expand-btn"
              onClick={onToggleCollapse}
              aria-label="Expand sidebar"
              title="Expand sidebar"
            >
              <ChevronRight size={18} />
            </button>
          )}
        </div>

        {/* Navigation Sections */}
        <nav className="sidebar-nav" aria-label="Main Navigation">
          {sections.map((section) => (
            <div key={section.title} className="nav-group">
              {!isCollapsed && <div className="nav-section-label">{section.title}</div>}
              {isCollapsed && <div className="nav-section-divider" />}
              <div className="nav-items-list">
                {section.items.map((item) => {
                  const isActive = activeTab === item.key;
                  const itemButton = (
                    <button
                      key={item.key}
                      className={`nav-item ${isActive ? 'active' : ''}`}
                      onClick={() => handleItemClick(item.key)}
                      aria-label={item.label}
                      aria-current={isActive ? 'page' : undefined}
                      title={isCollapsed ? item.label : undefined}
                    >
                      <span className="nav-item-icon">{item.icon}</span>
                      {!isCollapsed && <span className="nav-item-label">{item.label}</span>}

                      {item.isLive && (
                        <span
                          className={`nav-live-dot ${
                            isBackendConnected ? 'dot-safe' : 'dot-critical'
                          }`}
                          title={isBackendConnected ? 'Backend Connected' : 'Backend Offline'}
                        />
                      )}

                      {item.badge !== undefined && (
                        <span className={`nav-badge nav-badge-${item.badgeVariant || 'primary'} ${isCollapsed ? 'nav-badge-collapsed' : ''}`}>
                          {item.badge}
                        </span>
                      )}
                    </button>
                  );

                  if (isCollapsed) {
                    return (
                      <WarmTooltip key={item.key} content={item.label} side="right">
                        {itemButton}
                      </WarmTooltip>
                    );
                  }
                  return itemButton;
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Footer Info */}
        <div className="sidebar-footer">
          <div className="footer-system-pill" title={isBackendConnected ? 'Flask API Active · v1.2' : 'Flask API Offline'}>
            <span className={`system-status-indicator ${isBackendConnected ? 'indicator-online' : 'indicator-offline'}`} />
            {!isCollapsed && (
              <div className="footer-status-text">
                <span className="footer-status-title">
                  {isBackendConnected ? 'Flask API Active' : 'Flask API Offline'}
                </span>
                <span className="footer-status-version">IDGuard Platform v1.2</span>
              </div>
            )}
          </div>
        </div>
      </aside>
    </>
  );
};
