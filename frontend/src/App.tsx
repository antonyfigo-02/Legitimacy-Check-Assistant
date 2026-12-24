import React, { useState, useEffect, useCallback, Suspense, lazy } from 'react';
import { Sidebar } from './components/layout/Sidebar';
import { Header } from './components/layout/Header';
import { QuickScannerModal } from './components/dashboard/QuickScannerModal';
import { checkBackendHealth, fetchAlertMetrics, fetchIncidents, isBackendConfigured } from './services/api';
import { HealthResponse, NavigationItemKey } from './types';
import { AuthProvider } from './context/AuthContext';
import './App.css';

// Route-level code splitting via React.lazy for optimized bundle performance
const DashboardView = lazy(() => import('./views/DashboardView').then((m) => ({ default: m.DashboardView })));
const DocumentVerificationView = lazy(() => import('./views/DocumentVerificationView').then((m) => ({ default: m.DocumentVerificationView })));
const FaceVerificationView = lazy(() => import('./views/FaceVerificationView').then((m) => ({ default: m.FaceVerificationView })));
const DeepfakeDetectionView = lazy(() => import('./views/DeepfakeDetectionView').then((m) => ({ default: m.DeepfakeDetectionView })));
const PhishingDetectionView = lazy(() => import('./views/PhishingDetectionView').then((m) => ({ default: m.PhishingDetectionView })));
const IdentityTheftView = lazy(() => import('./views/IdentityTheftView').then((m) => ({ default: m.IdentityTheftView })));
const PaymentFraudView = lazy(() => import('./views/PaymentFraudView').then((m) => ({ default: m.PaymentFraudView })));
const AccountSecurityView = lazy(() => import('./views/AccountSecurityView').then((m) => ({ default: m.AccountSecurityView })));
const PrivacyProtectionView = lazy(() => import('./views/PrivacyProtectionView').then((m) => ({ default: m.PrivacyProtectionView })));
const RiskAssessmentView = lazy(() => import('./views/RiskAssessmentView').then((m) => ({ default: m.RiskAssessmentView })));
const ThreatAlertsView = lazy(() => import('./views/ThreatAlertsView').then((m) => ({ default: m.ThreatAlertsView })));
const IncidentManagementView = lazy(() => import('./views/IncidentManagementView').then((m) => ({ default: m.IncidentManagementView })));
const EvidenceReportsView = lazy(() => import('./views/EvidenceReportsView').then((m) => ({ default: m.EvidenceReportsView })));
const FamilyProtectionView = lazy(() => import('./views/FamilyProtectionView').then((m) => ({ default: m.FamilyProtectionView })));
const AccountSettingsView = lazy(() => import('./views/AccountSettingsView').then((m) => ({ default: m.AccountSettingsView })));
const SystemStatusView = lazy(() => import('./views/SystemStatusView').then((m) => ({ default: m.SystemStatusView })));
const LoginView = lazy(() => import('./views/LoginView').then((m) => ({ default: m.LoginView })));
const RegisterView = lazy(() => import('./views/RegisterView').then((m) => ({ default: m.RegisterView })));

const ModuleFallbackLoading: React.FC = () => (
  <div className="flex items-center justify-center p-12 min-h-[400px]">
    <div className="flex flex-col items-center gap-3">
      <div className="w-8 h-8 border-3 border-blue-500/20 border-t-blue-600 rounded-full animate-spin" />
      <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">Loading module workspace...</span>
    </div>
  </div>
);

export const AppContent: React.FC = () => {
  const [activeTab, setActiveTabState] = useState<NavigationItemKey>(() => {
    try {
      const paramTab = new URLSearchParams(window.location.search).get('tab') as NavigationItemKey;
      if (paramTab) return paramTab;
      const hashTab = window.location.hash.replace('#', '') as NavigationItemKey;
      if (hashTab) return hashTab;
    } catch {}
    return 'dashboard';
  });

  const setActiveTab = useCallback((tab: NavigationItemKey) => {
    setActiveTabState(tab);
    try {
      const url = new URL(window.location.href);
      url.searchParams.set('tab', tab);
      window.history.replaceState(null, '', url.toString());
    } catch {}
  }, []);
  const [healthData, setHealthData] = useState<HealthResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | undefined>(undefined);
  const [loading, setLoading] = useState<boolean>(true);
  const [isScannerOpen, setIsScannerOpen] = useState<boolean>(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState<boolean>(false);
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('idguard_sidebar_collapsed') === 'true';
    } catch {
      return false;
    }
  });

  const toggleSidebarCollapse = useCallback(() => {
    setIsSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('idguard_sidebar_collapsed', String(next));
      } catch {}
      return next;
    });
  }, []);

  // Prevent unwanted background scrolling while mobile drawer is open
  useEffect(() => {
    if (isMobileMenuOpen) {
      document.body.style.overflow = 'hidden';
    } else {
      document.body.style.overflow = '';
    }
    return () => {
      document.body.style.overflow = '';
    };
  }, [isMobileMenuOpen]);

  // Global Escape key handler
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (isMobileMenuOpen) {
          setIsMobileMenuOpen(false);
        } else if (isScannerOpen) {
          setIsScannerOpen(false);
        }
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isMobileMenuOpen, isScannerOpen]);

  // Real-time telemetry badge counters
  const [unreadAlertsCount, setUnreadAlertsCount] = useState<number>(0);
  const [activeCriticalCount, setActiveCriticalCount] = useState<number>(0);
  const [openIncidentsCount, setOpenIncidentsCount] = useState<number>(0);

  const fetchHealth = useCallback(async () => {
    setLoading(true);
    const result = await checkBackendHealth();
    if (result.error) {
      setError(result.error);
      setHealthData(null);
    } else if (result.data) {
      setHealthData(result.data);
      setError(null);
    }
    setLatencyMs(result.latencyMs);
    setLoading(false);
  }, []);

  const refreshCounters = useCallback(async () => {
    try {
      const [alertRes, incidentRes] = await Promise.allSettled([
        fetchAlertMetrics(),
        fetchIncidents({ status: 'open', page_size: 1 })
      ]);

      if (alertRes.status === 'fulfilled' && alertRes.value.data) {
        setUnreadAlertsCount(alertRes.value.data.unread_alerts || 0);
        setActiveCriticalCount(alertRes.value.data.active_critical || 0);
      }

      if (incidentRes.status === 'fulfilled' && incidentRes.value.data) {
        setOpenIncidentsCount(incidentRes.value.data.total || 0);
      }
    } catch {
      // Safe fallback: zero/empty badges on network failure
    }
  }, []);

  useEffect(() => {
    fetchHealth();

    // Only establish telemetry polling if backend is configured
    if (isBackendConfigured()) {
      refreshCounters();

      const interval = setInterval(() => {
        fetchHealth();
        refreshCounters();
      }, 30000);

      const handleAlertsUpdate = () => refreshCounters();
      window.addEventListener('idguard:alerts-updated', handleAlertsUpdate);
      window.addEventListener('idguard:incidents-updated', handleAlertsUpdate);

      return () => {
        clearInterval(interval);
        window.removeEventListener('idguard:alerts-updated', handleAlertsUpdate);
        window.removeEventListener('idguard:incidents-updated', handleAlertsUpdate);
      };
    }
  }, [fetchHealth, refreshCounters]);

  const isConnected = isBackendConfigured() && !error && (healthData ? healthData.status === 'healthy' : false);

  return (
    <div className="app-container">
      {/* 13-Module Enterprise Sidebar */}
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        isBackendConnected={isConnected}
        isCollapsed={isSidebarCollapsed}
        onToggleCollapse={toggleSidebarCollapse}
        isOpenMobile={isMobileMenuOpen}
        onCloseMobile={() => setIsMobileMenuOpen(false)}
        unreadAlertsCount={unreadAlertsCount}
        activeCriticalCount={activeCriticalCount}
        openIncidentsCount={openIncidentsCount}
      />

      <main className="app-main">
        {/* Navigation Breadcrumb Header */}
        <Header
          activeTab={activeTab}
          isBackendConnected={isConnected}
          onOpenScanner={() => setIsScannerOpen(true)}
          isSidebarCollapsed={isSidebarCollapsed}
          onToggleSidebar={toggleSidebarCollapse}
          onToggleMobileMenu={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
          onSelectTab={setActiveTab}
          unreadAlertCount={unreadAlertsCount}
        />

        {/* Dynamic Multi-Module Content Area */}
        <div className="content-area">
          <Suspense fallback={<ModuleFallbackLoading />}>
            {activeTab === 'login' && <LoginView onNavigate={setActiveTab} />}

            {activeTab === 'register' && <RegisterView onNavigate={setActiveTab} />}

            {activeTab === 'dashboard' && (
              <DashboardView
                onNavigate={setActiveTab}
                onOpenQuickScan={() => setIsScannerOpen(true)}
              />
            )}

            {activeTab === 'document-verification' && <DocumentVerificationView />}

            {activeTab === 'face-verification' && <FaceVerificationView />}

            {activeTab === 'deepfake-detection' && <DeepfakeDetectionView />}

            {activeTab === 'phishing-detection' && <PhishingDetectionView />}

            {activeTab === 'identity-theft' && <IdentityTheftView />}

            {activeTab === 'payment-fraud' && <PaymentFraudView />}

            {activeTab === 'account-security' && <AccountSecurityView />}

            {activeTab === 'privacy-protection' && <PrivacyProtectionView />}

            {activeTab === 'ai-risk-assessment' && <RiskAssessmentView onNavigate={setActiveTab} />}

            {activeTab === 'threat-alerts' && <ThreatAlertsView />}

            {activeTab === 'incident-management' && <IncidentManagementView />}

            {activeTab === 'evidence-reports' && <EvidenceReportsView />}

            {activeTab === 'family-protection' && <FamilyProtectionView />}

            {activeTab === 'account-settings' && <AccountSettingsView onNavigate={setActiveTab} />}

            {activeTab === 'system-status' && (
              <SystemStatusView
                healthData={healthData}
                error={error}
                latencyMs={latencyMs}
                loading={loading}
                onRefresh={fetchHealth}
              />
            )}
          </Suspense>
        </div>
      </main>

      {/* Global Quick Threat Scanner Modal */}
      <QuickScannerModal
        isOpen={isScannerOpen}
        onClose={() => setIsScannerOpen(false)}
        onNavigate={setActiveTab}
      />
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
};

export default App;
