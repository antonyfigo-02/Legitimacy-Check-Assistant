import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Bell,
  Search,
  ScanLine,
  Menu,
  LogOut,
  LogIn,
  Loader2,
  AlertTriangle,
  FileCheck,
  ShieldAlert,
  Archive,
  Compass,
  X
} from 'lucide-react';
import { Button } from '../common/Button';
import { Badge } from '../common/Badge';
import { NavigationItemKey, SearchResultItem } from '../../types';
import { useAuth } from '../../context/AuthContext';
import { searchGlobal } from '../../services/api';

interface HeaderProps {
  activeTab: NavigationItemKey;
  isBackendConnected: boolean;
  onOpenScanner: () => void;
  onToggleMobileMenu?: () => void;
  isSidebarCollapsed?: boolean;
  onToggleSidebar?: () => void;
  onSelectTab: (tab: NavigationItemKey) => void;
  unreadAlertCount?: number;
}

const tabTitles: Record<NavigationItemKey, { title: string; category: string }> = {
  'dashboard': { title: 'Security Dashboard', category: 'Overview' },
  'document-verification': { title: 'Document Verification & OCR', category: 'Identity Verification' },
  'face-verification': { title: 'Facial Biometric & Liveness Verification', category: 'Identity Verification' },
  'deepfake-detection': { title: 'Deepfake & Synthetic Media Detection', category: 'Identity Verification' },
  'phishing-detection': { title: 'Phishing & Deceptive URL Detection', category: 'Threat Detection' },
  'identity-theft': { title: 'Identity Theft & Exposure Monitoring', category: 'Threat Detection' },
  'payment-fraud': { title: 'Payment Fraud & Velocity Anomaly Detection', category: 'Threat Detection' },
  'account-security': { title: 'Account Security & Session Telemetry', category: 'Account & Privacy' },
  'privacy-protection': { title: 'Privacy Protection & Exposure Checklist', category: 'Account & Privacy' },
  'ai-risk-assessment': { title: 'AI-Based Risk Scoring & Attribution', category: 'Intelligence & Response' },
  'threat-alerts': { title: 'Threat Alert Centre & Notifications', category: 'Intelligence & Response' },
  'incident-management': { title: 'Incident Case Management & Evidence', category: 'Intelligence & Response' },
  'evidence-reports': { title: 'Evidence Reports & Forensics Export', category: 'Intelligence & Response' },
  'family-protection': { title: 'Family Protection Network', category: 'Personal Protection' },
  'account-settings': { title: 'Account Settings & Access Control', category: 'Settings' },
  'system-status': { title: 'System Status & API Diagnostics', category: 'Settings' },
  'login': { title: 'Sign In', category: 'Authentication' },
  'register': { title: 'Create Account', category: 'Authentication' },
};

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  isBackendConnected,
  onOpenScanner,
  onToggleMobileMenu,
  isSidebarCollapsed = false,
  onToggleSidebar,
  onSelectTab,
  unreadAlertCount = 0,
}) => {
  const { user, isAuthenticated, logout } = useAuth();
  const pageInfo = tabTitles[activeTab] || { title: 'Dashboard', category: 'Platform' };

  // Search state
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<SearchResultItem[]>([]);
  const [isSearching, setIsSearching] = useState(false);
  const [isDropdownOpen, setIsDropdownOpen] = useState(false);
  const [selectedIndex, setSelectedIndex] = useState(-1);
  const [searchError, setSearchError] = useState<string | null>(null);

  const searchContainerRef = useRef<HTMLDivElement>(null);
  const debounceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const initials = user?.full_name
    ? user.full_name.split(' ').map((n) => n[0]).join('').substring(0, 2).toUpperCase()
    : 'ID';

  // Perform search query
  const executeSearch = useCallback(async (query: string) => {
    if (!query.trim() || query.trim().length < 2) {
      setSearchResults([]);
      setIsDropdownOpen(false);
      setIsSearching(false);
      setSearchError(null);
      return;
    }

    setIsSearching(true);
    setSearchError(null);
    try {
      const res = await searchGlobal(query.trim(), 12);
      if (res.error) {
        setSearchError(res.error);
        setSearchResults([]);
      } else if (res.data) {
        setSearchResults(res.data.data);
        setIsDropdownOpen(true);
      }
    } catch {
      setSearchError('Search failed to execute.');
      setSearchResults([]);
    } finally {
      setIsSearching(false);
    }
  }, []);

  // Handle query input with 300ms debounce
  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setSearchQuery(val);
    setSelectedIndex(-1);

    if (debounceTimerRef.current) {
      clearTimeout(debounceTimerRef.current);
    }

    if (val.trim().length < 2) {
      setSearchResults([]);
      setIsDropdownOpen(false);
      setIsSearching(false);
      return;
    }

    setIsSearching(true);
    debounceTimerRef.current = setTimeout(() => {
      executeSearch(val);
    }, 300);
  };

  // Keyboard navigation
  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!isDropdownOpen && e.key !== 'Escape') {
      if (searchQuery.trim().length >= 2) {
        setIsDropdownOpen(true);
      }
      return;
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev < searchResults.length - 1 ? prev + 1 : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev > 0 ? prev - 1 : searchResults.length - 1));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (selectedIndex >= 0 && searchResults[selectedIndex]) {
        handleSelectResult(searchResults[selectedIndex]);
      } else if (searchResults.length > 0) {
        handleSelectResult(searchResults[0]);
      }
    } else if (e.key === 'Escape') {
      setIsDropdownOpen(false);
      setSelectedIndex(-1);
    }
  };

  const handleSelectResult = (item: SearchResultItem) => {
    onSelectTab(item.destination);
    setIsDropdownOpen(false);
    setSearchQuery('');
    setSelectedIndex(-1);
  };

  const handleClearSearch = () => {
    setSearchQuery('');
    setSearchResults([]);
    setIsDropdownOpen(false);
    setSelectedIndex(-1);
  };

  // Close dropdown on click outside
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (searchContainerRef.current && !searchContainerRef.current.contains(event.target as Node)) {
        setIsDropdownOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const getResultIcon = (type: string) => {
    switch (type) {
      case 'alert':
        return <ShieldAlert size={14} className="text-critical" />;
      case 'incident':
        return <Archive size={14} className="text-warning" />;
      case 'report':
        return <FileCheck size={14} className="icon-blue" />;
      case 'phishing_scan':
        return <AlertTriangle size={14} className="text-critical" />;
      default:
        return <Compass size={14} className="icon-blue" />;
    }
  };

  return (
    <header className="app-header">
      <div className="header-left">
        <button
          className={`mobile-hamburger-btn header-menu-toggle-btn ${isSidebarCollapsed ? 'sidebar-is-collapsed' : ''}`}
          onClick={() => {
            if (window.innerWidth <= 900 && onToggleMobileMenu) {
              onToggleMobileMenu();
            } else if (onToggleSidebar) {
              onToggleSidebar();
            }
          }}
          aria-label={isSidebarCollapsed ? 'Expand navigation sidebar' : 'Toggle navigation menu'}
          aria-expanded={!isSidebarCollapsed}
          title={isSidebarCollapsed ? 'Expand sidebar' : 'Toggle sidebar'}
        >
          <Menu size={20} />
        </button>

        <div className="header-breadcrumbs">
          <span className="breadcrumb-category">{pageInfo.category}</span>
          <span className="breadcrumb-separator">/</span>
          <span className="breadcrumb-current">{pageInfo.title}</span>
        </div>
      </div>

      <div className="header-actions">
        {/* Quick Threat Scanner Action Button */}
        <Button
          variant="outline"
          size="sm"
          icon={<ScanLine size={15} />}
          onClick={onOpenScanner}
          className="header-scan-btn"
        >
          Quick Scan
        </Button>

        {/* Global Search Input with Functional Dropdown */}
        <div className="header-search" ref={searchContainerRef}>
          {isSearching ? (
            <Loader2 size={15} className="header-search-icon animate-spin text-blue" />
          ) : (
            <Search size={15} className="header-search-icon" />
          )}
          <input
            type="text"
            placeholder="Search alerts, cases, reports, modules..."
            className="header-search-input"
            value={searchQuery}
            onChange={handleInputChange}
            onKeyDown={handleKeyDown}
            onFocus={() => {
              if (searchQuery.trim().length >= 2 && searchResults.length > 0) {
                setIsDropdownOpen(true);
              }
            }}
            aria-label="Search IDGuard platform"
            aria-expanded={isDropdownOpen}
          />
          {searchQuery && (
            <button
              className="search-clear-btn"
              onClick={handleClearSearch}
              aria-label="Clear search"
            >
              <X size={13} />
            </button>
          )}

          {/* Search Results Dropdown */}
          {isDropdownOpen && (
            <div className="header-search-dropdown" role="listbox">
              {searchError ? (
                <div className="search-dropdown-message text-critical">
                  <AlertTriangle size={14} />
                  <span>{searchError}</span>
                </div>
              ) : searchResults.length === 0 ? (
                <div className="search-dropdown-message">
                  {isSearching ? 'Searching across security records...' : `No records found for "${searchQuery}"`}
                </div>
              ) : (
                <div className="search-results-list">
                  <div className="search-results-count">
                    Found {searchResults.length} {searchResults.length === 1 ? 'match' : 'matches'}
                  </div>
                  {searchResults.map((item, idx) => (
                    <div
                      key={`${item.type}-${item.id}-${idx}`}
                      className={`search-result-item ${selectedIndex === idx ? 'selected' : ''}`}
                      onClick={() => handleSelectResult(item)}
                      onMouseEnter={() => setSelectedIndex(idx)}
                      role="option"
                      aria-selected={selectedIndex === idx}
                    >
                      <div className="search-result-icon">
                        {getResultIcon(item.type)}
                      </div>
                      <div className="search-result-content">
                        <div className="search-result-header">
                          <span className="search-result-title">{item.title}</span>
                          <Badge
                            variant={
                              item.severity === 'critical' ? 'critical' :
                              item.severity === 'high' || item.severity === 'warning' ? 'warning' :
                              item.type === 'module' ? 'primary' : 'safe'
                            }
                            size="sm"
                          >
                            {item.type.replace('_', ' ').toUpperCase()}
                          </Badge>
                        </div>
                        <p className="search-result-desc">{item.description}</p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Backend Connectivity & Session Status Pill */}
        <button
          className={`status-pill ${
            !isBackendConnected
              ? 'status-pill-critical'
              : isAuthenticated
              ? 'status-pill-safe'
              : 'status-pill-info'
          }`}
          onClick={() => onSelectTab('system-status')}
          title={
            !isBackendConnected
              ? 'Backend service is offline or unreachable (/api/health). Click for diagnostics.'
              : isAuthenticated
              ? `Backend online · Session active for ${user?.email || 'operator'} · Protection subsystems operational.`
              : 'Backend online · Guest browsing session · Sign in to access private telemetry.'
          }
        >
          <span className="status-dot" />
          <span className="status-pill-text">
            {!isBackendConnected
              ? 'API Offline'
              : isAuthenticated
              ? 'System Operational'
              : 'API Online · Guest'}
          </span>
        </button>

        {/* Notifications Icon with active badge */}
        <button
          className="icon-button header-notif-btn"
          onClick={() => onSelectTab('threat-alerts')}
          title={unreadAlertCount > 0 ? `${unreadAlertCount} unread threat alert${unreadAlertCount > 1 ? 's' : ''}` : 'No unread threat alerts'}
          aria-label="View notifications"
        >
          <Bell size={18} />
          {unreadAlertCount > 0 && (
            <span className="notif-badge-indicator" />
          )}
        </button>

        {/* User Profile Summary or Auth Buttons */}
        {isAuthenticated && user ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <div
              className="user-profile-widget"
              onClick={() => onSelectTab('account-settings')}
              style={{ cursor: 'pointer' }}
              title="View account settings"
            >
              <div className="avatar-circle">
                {initials}
              </div>
              <div className="user-text-info">
                <span className="user-display-name">{user.full_name}</span>
                <span className="user-role-label">{user.role.toUpperCase()}</span>
              </div>
            </div>

            <button
              className="icon-button"
              onClick={async () => {
                await logout();
                onSelectTab('login');
              }}
              title="Sign Out"
              aria-label="Sign Out"
            >
              <LogOut size={16} />
            </button>
          </div>
        ) : (
          <div style={{ display: 'flex', gap: '8px' }}>
            <Button
              variant="outline"
              size="sm"
              icon={<LogIn size={14} />}
              onClick={() => onSelectTab('login')}
            >
              Sign In
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => onSelectTab('register')}
            >
              Register
            </Button>
          </div>
        )}
      </div>
    </header>
  );
};
