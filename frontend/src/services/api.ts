import {
  HealthResponse,
  ApiResponse,
  ApiPhishingScanRecord,
  AuthUser,
  AuthSessionItem,
  AuthAuditLogItem,
  DocumentVerificationData,
  OcrEngineStatus,
  FaceVerificationRecord,
  FaceModelStatus,
  DeepfakeAnalysisRecord,
  DeepfakeModelStatus,
  MonitoredIdentity,
  IdentityBreachRecord,
  ImpersonationReport,
  IdentityProviderStatus,
  IdentityExposureOverview,
  PaymentTransactionRecord,
  PaymentCustomerBaseline,
  PaymentSummaryStats,
  PaymentModelEvaluation,
  PaymentBatchAnalysisResult,
  PrivacyProfileData,
  DataBrokerRecord,
  PrivacyAssessmentData,
  PrivacyRemovalRequestRecord,
  PrivacyRightsRequestRecord,
  PrivacyConsentRecord,
  PrivacyOverviewData,
  AccountSecurityOverviewData,
  AccountSecurityEventRecord,
  UserKnownDeviceRecord,
  UserDeviceIdentifierRecord,
  AccountSecurityEvaluationData,
  AccountActiveSessionRecord,
  AccountSecurityAlertRecord,
  UnifiedRiskOverviewData,
  UnifiedRiskAssessmentSnapshot,
  UnifiedRiskSignal,
  UnifiedRiskEvidenceCorrelation,
  UnifiedModuleCoverageItem,
  SearchResultItem,
  SearchApiResponse
} from '../types';

export type { SearchResultItem, SearchApiResponse };

/**
 * Configuration & Environment Detection for IDGuard API Gateway
 *
 * In local development, requests use relative paths routed through the Vite dev proxy (:5173 -> :5000).
 * In production, requests use the configurable VITE_API_BASE_URL.
 * If VITE_API_BASE_URL is not configured in production, the application operates in decoupled frontend mode,
 * preventing requests to Netlify SPA fallback (index.html) and presenting clean connection-pending states.
 */
const CONFIGURED_API_URL = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');

export function isLocalDevEnvironment(): boolean {
  try {
    if (import.meta.env.DEV) return true;
    if (typeof window !== 'undefined' && window.location) {
      const hostname = window.location.hostname;
      return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '0.0.0.0';
    }
  } catch {}
  return false;
}

export function isBackendConfigured(): boolean {
  if (CONFIGURED_API_URL.length > 0) return true;
  if (isLocalDevEnvironment()) return true;
  // In Vercel full-stack deployment, relative /api paths are reverse-proxied to Railway backend
  if (typeof window !== 'undefined' && window.location) {
    const host = window.location.hostname;
    if (host.endsWith('.vercel.app') || host === 'idguard-ten.vercel.app') {
      return true;
    }
  }
  return false;
}

export function getApiBaseUrl(): string {
  if (CONFIGURED_API_URL.length > 0) {
    return CONFIGURED_API_URL;
  }
  return '';
}

export function buildApiUrl(path: string): string {
  const base = getApiBaseUrl();
  if (base) {
    const cleanPath = path.startsWith('/') ? path : `/${path}`;
    return `${base}${cleanPath}`;
  }
  return path;
}

/**
 * Robust API fetch wrapper:
 * 1. Resolves configured production API base URL.
 * 2. Prevents requesting Netlify SPA fallback when backend is unlinked.
 * 3. Returns standard 503 connection-pending JSON response when unconfigured.
 * 4. Guards against unexpected HTML responses from misconfigured proxies.
 */
export async function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  if (!isBackendConfigured()) {
    return new Response(
      JSON.stringify({
        status: 'connection_pending',
        message: 'Backend API connection pending. Cloud backend deployment is scheduled separately.',
        data: null,
      }),
      {
        status: 503,
        statusText: 'Service Unavailable',
        headers: {
          'Content-Type': 'application/json',
        },
      }
    );
  }

  const url = buildApiUrl(input);
  try {
    const response = await fetch(url, init);

    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('text/html')) {
      return new Response(
        JSON.stringify({
          status: 'error',
          message: `Backend returned unexpected HTML response (HTTP ${response.status}). Service may be starting up.`,
          data: null,
        }),
        {
          status: response.status >= 400 ? response.status : 502,
          statusText: response.statusText || 'Bad Gateway',
          headers: {
            'Content-Type': 'application/json',
          },
        }
      );
    }

    return response;
  } catch (err: any) {
    return new Response(
      JSON.stringify({
        status: 'connection_error',
        message: `Network error connecting to IDGuard backend API: ${err?.message || 'Connection refused'}. Service may be starting or offline.`,
        data: null,
      }),
      {
        status: 503,
        statusText: 'Service Unavailable',
        headers: {
          'Content-Type': 'application/json',
        },
      }
    );
  }
}

/**
 * Retrieves the client-readable CSRF token from the `idguard_csrf` cookie.
 */
export function getCsrfToken(): string | null {
  const match = document.cookie.match(new RegExp('(^| )idguard_csrf=([^;]+)'));
  return match ? decodeURIComponent(match[2]) : null;
}

/**
 * Helper to build headers with CSRF protection for state-changing requests.
 */
function getHeaders(isJson: boolean = true): HeadersInit {
  const headers: Record<string, string> = {
    'Accept': 'application/json',
  };
  if (isJson) {
    headers['Content-Type'] = 'application/json';
  }
  const csrf = getCsrfToken();
  if (csrf) {
    headers['X-CSRF-Token'] = csrf;
  }
  return headers;
}

/**
 * Registers a new user account with Argon2id password hashing.
 */
export async function registerUser(
  fullName: string,
  email: string,
  password: string,
  confirmPassword: string
): Promise<ApiResponse<AuthUser>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/register', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        full_name: fullName,
        email,
        password,
        confirm_password: confirmPassword,
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Registration failed.', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during registration.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Logs in with email & password, establishing an HttpOnly session cookie.
 */
export async function loginUser(
  email: string,
  password: string
): Promise<ApiResponse<{ user: AuthUser; csrf_token: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/login', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ email, password }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Invalid credentials.', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during login.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Logs out and clears session cookies on client and server.
 */
export async function logoutUser(): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/logout', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during logout.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves the current authenticated user profile using the active session cookie.
 */
export async function fetchCurrentUser(): Promise<ApiResponse<{ user: AuthUser; session_id: number }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/me', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    if (!response.ok) {
      return { error: 'Unauthorized', latencyMs };
    }
    const body = await response.json();
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error verifying session.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Updates the user's display name and preferences.
 */
export async function updateUserProfile(
  fullName: string,
  preferences?: Record<string, unknown>
): Promise<ApiResponse<{ full_name: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/profile', {
      method: 'PUT',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ full_name: fullName, preferences }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Profile update failed.', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error updating profile.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Changes user password with Argon2id hashing and invalidates other sessions.
 */
export async function changeUserPassword(
  currentPassword: string,
  newPassword: string,
  confirmPassword: string
): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/change-password', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Password change failed.', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error changing password.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Lists all active authenticated sessions for the current user.
 */
export async function fetchActiveSessions(): Promise<ApiResponse<AuthSessionItem[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/sessions', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch sessions.', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching sessions.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Revokes a specific session by its database session ID.
 */
export async function revokeSession(sessionId: number): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/sessions/revoke', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ session_id: sessionId }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to revoke session.', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error revoking session.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Revokes all other sessions except the current active session.
 */
export async function revokeAllSessions(): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/sessions/revoke-all', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to revoke other sessions.', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error revoking all sessions.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves the user's security audit history.
 */
export async function fetchUserAuditLogs(): Promise<ApiResponse<AuthAuditLogItem[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/auth/audit-logs', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch audit logs.', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching audit logs.',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Checks the operational health of the IDGuard backend API.
 * Communicates via the Vite development proxy (/api -> http://127.0.0.1:5000).
 */
export async function checkBackendHealth(): Promise<ApiResponse<HealthResponse>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/health', {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
      },
    });

    const latencyMs = Math.round(performance.now() - startTime);

    if (!response.ok) {
      const body = await response.json().catch(() => null);
      return {
        error: body?.message || `Server responded with HTTP ${response.status} (${response.statusText})`,
        latencyMs,
      };
    }

    const data: HealthResponse = await response.json();
    return {
      data,
      latencyMs,
    };
  } catch (err: unknown) {
    const latencyMs = Math.round(performance.now() - startTime);
    const message = err instanceof Error ? err.message : 'Unknown network failure';
    return {
      error: `Failed to connect to backend: ${message}`,
      latencyMs,
    };
  }
}

/**
 * Executes real-time phishing detection for URLs, SMS, or Email messages.
 * Communicates with POST /api/v1/phishing/scan.
 */
export async function scanPhishingContent(
  inputType: 'url' | 'sms' | 'email' | 'qr_code',
  content: string
): Promise<ApiResponse<ApiPhishingScanRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/phishing/scan', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        input_type: inputType,
        content: content,
      }),
    });

    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();

    if (!response.ok) {
      return {
        error: body.message || `Scan request failed with HTTP ${response.status}`,
        latencyMs,
      };
    }

    return {
      data: body.data,
      latencyMs,
    };
  } catch (err: unknown) {
    const latencyMs = Math.round(performance.now() - startTime);
    const message = err instanceof Error ? err.message : 'Network error during scan';
    return {
      error: message,
      latencyMs,
    };
  }
}

/**
 * Retrieves chronological phishing scan history from the backend database.
 * Communicates with GET /api/v1/phishing/history.
 */
export async function fetchPhishingHistory(limit: number = 15): Promise<ApiResponse<ApiPhishingScanRecord[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/phishing/history?limit=${limit}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });

    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();

    if (!response.ok) {
      return {
        error: body.message || `History request failed with HTTP ${response.status}`,
        latencyMs,
      };
    }

    return {
      data: body.data,
      latencyMs,
    };
  } catch (err: unknown) {
    const latencyMs = Math.round(performance.now() - startTime);
    const message = err instanceof Error ? err.message : 'Network error fetching history';
    return {
      error: message,
      latencyMs,
    };
  }
}

/**
 * ============================================================================
 * MODULE 01: DOCUMENT VERIFICATION API CLIENTS
 * ============================================================================
 */

export interface DocumentProfilesResponse {
  [profileKey: string]: {
    label: string;
    types: string[];
    default_type: string;
  };
}

/**
 * Retrieves available document verification profiles and supported types.
 */
export async function fetchDocumentProfiles(): Promise<ApiResponse<DocumentProfilesResponse>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/documents/profiles', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch document profiles', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching profiles',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Checks the status and host availability of the Tesseract OCR engine.
 */
export async function fetchOcrEngineStatus(): Promise<ApiResponse<OcrEngineStatus>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/documents/ocr-status', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch OCR status', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error checking OCR engine',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Uploads an identity, educational, or supporting document for OCR and forensic tamper analysis.
 * Uses multipart/form-data with session cookies and CSRF protection.
 */
export async function verifyDocument(
  file: File,
  verificationProfile: string,
  documentType: string
): Promise<ApiResponse<DocumentVerificationData>> {
  const startTime = performance.now();
  try {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('verification_profile', verificationProfile);
    formData.append('document_type', documentType);

    const response = await apiFetch('/api/v1/documents/verify', {
      method: 'POST',
      headers: getHeaders(false), // Omit Content-Type so browser sets multipart boundary
      credentials: 'include',
      body: formData,
    });

    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Document verification analysis failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during document upload',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves chronological document verification dossiers for the authenticated user.
 */
export async function fetchDocumentHistory(limit: number = 20): Promise<ApiResponse<DocumentVerificationData[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/documents/history?limit=${limit}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch verification history', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching history',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Downloads a signed forensic analysis report text dossier for a verified document.
 */
export async function downloadDocumentReport(verificationId: number): Promise<boolean> {
  try {
    const response = await apiFetch(`/api/v1/documents/${verificationId}/report`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });

    if (!response.ok) {
      throw new Error(`Report download failed with status ${response.status}`);
    }

    const blob = await response.blob();
    const downloadUrl = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = downloadUrl;
    a.download = `IDGuard-Document-Report-${verificationId}.txt`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(downloadUrl);
    document.body.removeChild(a);
    return true;
  } catch (err) {
    console.error('Report download error:', err);
    return false;
  }
}

// ==========================================
// MODULE 02: BIOMETRIC FACE VERIFICATION
// ==========================================

/**
 * Checks the availability, provenance, and SHA-256 hashes of YuNet & SFace models.
 */
export async function fetchFaceModelStatus(): Promise<ApiResponse<FaceModelStatus>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/face/model-status', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch face model status', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error checking face model status',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Submits Document Portrait and Selfie images for 1:1 facial biometric comparison.
 */
export async function verifyFaceBiometrics(
  documentPortrait: File,
  selfieImage: File,
  hasConsent: boolean,
  consentPurpose: string = 'identity_verification',
  documentVerificationId?: number
): Promise<ApiResponse<FaceVerificationRecord>> {
  const startTime = performance.now();
  try {
    const formData = new FormData();
    formData.append('document_portrait', documentPortrait);
    formData.append('selfie_image', selfieImage);
    formData.append('has_consent', String(hasConsent));
    formData.append('consent_purpose', consentPurpose);
    if (documentVerificationId !== undefined) {
      formData.append('document_verification_id', String(documentVerificationId));
    }

    const response = await apiFetch('/api/v1/face/verify', {
      method: 'POST',
      headers: getHeaders(false), // Omit Content-Type so boundary is set
      credentials: 'include',
      body: formData,
    });

    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || body.error || 'Biometric face verification failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during biometric verification',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves chronological face verification dossiers for the authenticated user.
 */
export async function fetchFaceHistory(limit: number = 20): Promise<ApiResponse<FaceVerificationRecord[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/face/history?limit=${limit}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch face verification history', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching face history',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Soft deletes / revokes a face verification audit dossier (Right to Erasure).
 */
export async function deleteFaceVerification(verificationId: string): Promise<ApiResponse<{ message: string; deleted_id: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/face/${verificationId}`, {
      method: 'DELETE',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to delete face verification dossier', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error deleting dossier',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// ==========================================
// MODULE 03: DEEPFAKE & SYNTHETIC MEDIA
// ==========================================

/**
 * Checks the status, version, SHA-256 digest, and analyzers of the deepfake detection engine.
 */
export async function fetchDeepfakeModelStatus(): Promise<ApiResponse<DeepfakeModelStatus>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/deepfake/model-status', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch deepfake model status', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error checking deepfake model status',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Submits an image (JPG, PNG, WebP) or video (MP4) for deepfake & synthetic media forensic analysis.
 */
export async function analyzeDeepfakeMedia(
  file: File
): Promise<ApiResponse<DeepfakeAnalysisRecord>> {
  const startTime = performance.now();
  try {
    const formData = new FormData();
    formData.append('media_file', file);

    const response = await apiFetch('/api/v1/deepfake/analyze', {
      method: 'POST',
      headers: getHeaders(false), // Omit Content-Type so boundary is set
      credentials: 'include',
      body: formData,
    });

    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || body.error || 'Deepfake forensic analysis failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during media analysis',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves chronological deepfake analyses for the authenticated user.
 */
export async function fetchDeepfakeHistory(limit: number = 20): Promise<ApiResponse<DeepfakeAnalysisRecord[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/deepfake/history?limit=${limit}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch deepfake analysis history', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching deepfake history',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Downloads a forensic evidence report with SHA-256 integrity checksum for a deepfake analysis dossier.
 */
export async function downloadDeepfakeReport(targetId: string | number): Promise<boolean> {
  try {
    const response = await apiFetch(`/api/v1/deepfake/${targetId}/report`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });

    if (!response.ok) {
      throw new Error(`Report download failed with status ${response.status}`);
    }

    const blob = await response.blob();
    const downloadUrl = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = downloadUrl;
    a.download = `IDGuard-Deepfake-Report-${targetId}.txt`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(downloadUrl);
    document.body.removeChild(a);
    return true;
  } catch (err) {
    console.error('Deepfake report download error:', err);
    return false;
  }
}

/**
 * Soft deletes a deepfake analysis dossier (Right to Erasure).
 */
export async function deleteDeepfakeAnalysis(targetId: string | number): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/deepfake/${targetId}`, {
      method: 'DELETE',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to delete deepfake dossier', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error deleting dossier',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// =============================================================================
// MODULE 05 — IDENTITY THEFT & EXPOSURE MONITORING
// =============================================================================

/**
 * Retrieves the breach intelligence provider diagnostic status and synthetic demo indicators.
 */
export async function fetchIdentityProviderStatus(): Promise<ApiResponse<IdentityProviderStatus>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/identity/status', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch provider status', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching provider status',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves an aggregated identity exposure overview for the authenticated user.
 */
export async function fetchIdentityExposureOverview(): Promise<ApiResponse<IdentityExposureOverview>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/identity/overview', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch identity overview', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching identity overview',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves list of all registered monitored digital identities.
 */
export async function fetchMonitoredIdentities(): Promise<ApiResponse<MonitoredIdentity[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/identity/monitored', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch monitored identities', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching monitored identities',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Registers a new digital identity indicator for exposure monitoring with mandatory consent.
 */
export async function addMonitoredIdentity(
  assetType: 'email' | 'domain' | 'phone',
  assetValue: string,
  label?: string,
  consent: boolean = true
): Promise<ApiResponse<MonitoredIdentity>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/identity/monitored', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        asset_type: assetType,
        asset_value: assetValue,
        label,
        consent,
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to register monitored identity', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error registering identity',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Verifies ownership of a monitored identity via challenge token or DNS TXT record.
 */
export async function verifyMonitoredIdentity(
  identityId: number,
  verificationToken: string
): Promise<ApiResponse<MonitoredIdentity>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/identity/monitored/${identityId}/verify`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        verification_token: verificationToken,
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Verification failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error verifying identity',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Triggers a live exposure scan against breach repositories for a verified identity.
 */
export async function scanMonitoredIdentity(
  identityId: number
): Promise<ApiResponse<{
  identity: MonitoredIdentity;
  provider: IdentityProviderStatus;
  exposures_count: number;
  exposure_score: number;
  risk_tier: 'low' | 'medium' | 'high' | 'critical';
  causal_factors: Array<{ factor: string; impact: string; description: string }>;
  remediation_recommendations: string[];
  breach_records: IdentityBreachRecord[];
}>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/identity/monitored/${identityId}/scan`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Exposure scan failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error scanning identity',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Soft deletes a monitored identity and its associated exposures (Right to Erasure).
 */
export async function deleteMonitoredIdentity(identityId: number): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/identity/monitored/${identityId}`, {
      method: 'DELETE',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to remove monitored identity', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error deleting identity',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Lists breach exposures for the user with optional filters.
 */
export async function fetchIdentityExposures(
  monitoredIdentityId?: number,
  remediationStatus?: string
): Promise<ApiResponse<IdentityBreachRecord[]>> {
  const startTime = performance.now();
  try {
    let url = '/api/v1/identity/exposures';
    const params = new URLSearchParams();
    if (monitoredIdentityId) params.append('monitored_identity_id', String(monitoredIdentityId));
    if (remediationStatus) params.append('remediation_status', remediationStatus);
    const query = params.toString();
    if (query) url += `?${query}`;

    const response = await apiFetch(url, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch breach exposures', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching exposures',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Updates remediation status for a breach record finding.
 */
export async function updateExposureRemediation(
  exposureId: string,
  remediationStatus: 'unresolved' | 'in_progress' | 'resolved' | 'ignored',
  notes?: string
): Promise<ApiResponse<IdentityBreachRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/identity/exposures/${exposureId}`, {
      method: 'PATCH',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        remediation_status: remediationStatus,
        remediation_notes: notes,
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to update remediation status', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error updating remediation',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Submits an impersonation incident report.
 */
export async function submitImpersonationReport(
  targetPlatform: string,
  impersonatorHandleUrl: string,
  evidenceNotes: string,
  monitoredIdentityId?: number
): Promise<ApiResponse<ImpersonationReport>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/identity/impersonations', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        target_platform: targetPlatform,
        impersonator_handle_url: impersonatorHandleUrl,
        evidence_notes: evidenceNotes,
        monitored_identity_id: monitoredIdentityId,
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to submit impersonation report', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error submitting report',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Lists user submitted impersonation reports.
 */
export async function fetchImpersonationReports(): Promise<ApiResponse<ImpersonationReport[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/identity/impersonations', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch impersonation reports', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching impersonations',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// ==========================================
// MODULE 06: PAYMENT FRAUD DETECTION ENGINE
// ==========================================

export interface AnalyzePaymentPayload {
  amount: number;
  currency?: string;
  merchant_name: string;
  merchant_category?: string;
  channel?: string;
  country_code?: string;
  is_card_present?: boolean;
  device_reference?: string;
  payment_method?: string;
  transaction_reference?: string;
  transaction_timestamp?: string;
}

/**
 * Analyzes a single transaction against customer baseline and fraud indicators.
 */
export async function analyzePaymentTransaction(
  payload: AnalyzePaymentPayload
): Promise<ApiResponse<PaymentTransactionRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/payments/analyze', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Payment analysis failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during transaction analysis',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Submits a batch of payment transactions (JSON array or CSV file).
 */
export async function analyzePaymentBatch(
  data: AnalyzePaymentPayload[] | File
): Promise<ApiResponse<PaymentBatchAnalysisResult>> {
  const startTime = performance.now();
  try {
    let response: Response;
    if (data instanceof File) {
      const formData = new FormData();
      formData.append('file', data);
      const headers: Record<string, string> = { 'Accept': 'application/json' };
      const csrf = getCsrfToken();
      if (csrf) {
        headers['X-CSRF-Token'] = csrf;
      }
      response = await apiFetch('/api/v1/payments/analyze-batch', {
        method: 'POST',
        headers,
        credentials: 'include',
        body: formData,
      });
    } else {
      response = await apiFetch('/api/v1/payments/analyze-batch', {
        method: 'POST',
        headers: getHeaders(true),
        credentials: 'include',
        body: JSON.stringify({ transactions: data }),
      });
    }
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Batch analysis failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error during batch analysis',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches transaction history and financial summary metrics.
 */
export async function fetchPaymentHistory(params?: {
  classification?: string;
  channel?: string;
  review_status?: string;
  limit?: number;
  offset?: number;
}): Promise<ApiResponse<{
  transactions: PaymentTransactionRecord[];
  summary: PaymentSummaryStats;
  total_count: number;
}>> {
  const startTime = performance.now();
  try {
    const query = new URLSearchParams();
    if (params?.classification && params.classification !== 'all') {
      query.append('classification', params.classification);
    }
    if (params?.channel && params.channel !== 'all') {
      query.append('channel', params.channel);
    }
    if (params?.review_status && params.review_status !== 'all') {
      query.append('review_status', params.review_status);
    }
    if (params?.limit) {
      query.append('limit', params.limit.toString());
    }
    if (params?.offset) {
      query.append('offset', params.offset.toString());
    }

    const response = await apiFetch(`/api/v1/payments/history?${query.toString()}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch payment history', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching payments',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches a single transaction by analysis_id or primary key id.
 */
export async function fetchPaymentTransaction(
  idOrAnalysisId: string | number
): Promise<ApiResponse<PaymentTransactionRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/payments/${idOrAnalysisId}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch transaction', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching transaction',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Updates review status ('flagged', 'cleared', 'escalated', 'unreviewed') and notes.
 */
export async function updatePaymentReview(
  idOrAnalysisId: string | number,
  reviewStatus: 'flagged' | 'cleared' | 'escalated' | 'unreviewed',
  reviewerNotes?: string
): Promise<ApiResponse<PaymentTransactionRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/payments/${idOrAnalysisId}/review`, {
      method: 'PATCH',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        review_status: reviewStatus,
        reviewer_notes: reviewerNotes,
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to update review status', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error updating review',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Soft-deletes a transaction from the active ledger.
 */
export async function deletePaymentTransaction(
  idOrAnalysisId: string | number
): Promise<ApiResponse<{ deleted: boolean }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/payments/${idOrAnalysisId}`, {
      method: 'DELETE',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to delete transaction', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error deleting transaction',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches user historical customer baseline.
 */
export async function fetchCustomerBaseline(): Promise<ApiResponse<PaymentCustomerBaseline>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/payments/baseline', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch customer baseline', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching baseline',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches model evaluation diagnostic metrics.
 */
export async function fetchPaymentEvaluation(): Promise<ApiResponse<PaymentModelEvaluation>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/payments/evaluation', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch model evaluation', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching evaluation',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Downloads transaction audit export in CSV, JSON, or TXT format.
 */
export async function downloadPaymentExport(format: 'csv' | 'json' | 'txt' = 'csv'): Promise<boolean> {
  try {
    const response = await apiFetch(`/api/v1/payments/export?format=${format}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    if (!response.ok) {
      throw new Error(`Export download failed with status ${response.status}`);
    }
    const blob = await response.blob();
    const downloadUrl = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = downloadUrl;
    a.download = `IDGuard-Payment-Ledger-${new Date().toISOString().slice(0, 10)}.${format}`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(downloadUrl);
    document.body.removeChild(a);
    return true;
  } catch (err) {
    console.error('Export download error:', err);
    return false;
  }
}

// =============================================================================
// MODULE 08: PRIVACY PROTECTION CENTRE API CLIENT
// =============================================================================

/**
 * Fetches the user's high-level privacy overview metrics and recent activity.
 */
export async function fetchPrivacyOverview(): Promise<ApiResponse<PrivacyOverviewData>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/overview', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch privacy overview', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching privacy overview',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches the user's personal privacy profile.
 */
export async function fetchPrivacyProfile(): Promise<ApiResponse<PrivacyProfileData | null>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/profile', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch privacy profile', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching privacy profile',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Saves or updates the user's personal privacy profile.
 */
export async function savePrivacyProfile(payload: {
  full_name?: string;
  primary_email?: string;
  additional_emails?: string[];
  phone_numbers?: string[];
  public_usernames?: string[];
  social_profiles?: string[];
  personal_websites?: string[];
  authorized_domains?: string[];
  known_exposure_notes?: string;
  consent_given: boolean;
}): Promise<ApiResponse<PrivacyProfileData>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/profile', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to save privacy profile', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error saving privacy profile',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Soft deletes the user's personal privacy profile.
 */
export async function deletePrivacyProfile(): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/profile', {
      method: 'DELETE',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to delete privacy profile', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error deleting privacy profile',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches status of privacy data providers.
 */
export async function fetchPrivacyProviders(): Promise<ApiResponse<{ providers: any[] }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/providers', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch privacy providers', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching providers',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches the catalogue of pre-seeded data brokers with optional filters.
 */
export async function fetchDataBrokers(params?: {
  jurisdiction?: string;
  category?: string;
  verification_status?: string;
  query?: string;
}): Promise<ApiResponse<DataBrokerRecord[]>> {
  const startTime = performance.now();
  try {
    const queryParams = new URLSearchParams();
    if (params?.jurisdiction) queryParams.set('jurisdiction', params.jurisdiction);
    if (params?.category) queryParams.set('category', params.category);
    if (params?.verification_status) queryParams.set('verification_status', params.verification_status);
    if (params?.query) queryParams.set('q', params.query);

    const url = `/api/v1/privacy/brokers${queryParams.toString() ? `?${queryParams.toString()}` : ''}`;
    const response = await apiFetch(url, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch data brokers', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching data brokers',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches a single data broker by ID.
 */
export async function fetchDataBroker(id: number): Promise<ApiResponse<DataBrokerRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/brokers/${id}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Broker not found', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching broker details',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Triggers a fresh privacy exposure assessment across breach logs, public footprint, and broker models.
 */
export async function runPrivacyAssessment(): Promise<ApiResponse<PrivacyAssessmentData>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/assess', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Privacy assessment failed', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error running privacy assessment',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches historical privacy assessments.
 */
export async function fetchPrivacyAssessments(): Promise<ApiResponse<PrivacyAssessmentData[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/assessments', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch assessments history', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching assessments',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Generates a tailored data broker opt-out request notice (enters 'awaiting_approval' status).
 */
export async function generateRemovalRequest(
  brokerId: number,
  requestType: string = 'opt_out'
): Promise<ApiResponse<PrivacyRemovalRequestRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/removal-requests', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ broker_id: brokerId, request_type: requestType }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to generate removal request', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error generating removal request',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches data broker removal requests.
 */
export async function fetchRemovalRequests(status?: string): Promise<ApiResponse<PrivacyRemovalRequestRecord[]>> {
  const startTime = performance.now();
  try {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    const response = await apiFetch(`/api/v1/privacy/removal-requests${query}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch removal requests', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching removal requests',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches a single removal request by ID.
 */
export async function fetchRemovalRequest(id: number): Promise<ApiResponse<PrivacyRemovalRequestRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/removal-requests/${id}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Removal request not found', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching removal request',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Approves a removal request (required before dispatch).
 */
export async function approveRemovalRequest(id: number): Promise<ApiResponse<PrivacyRemovalRequestRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/removal-requests/${id}/approve`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to approve removal request', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error approving request',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Submits an approved removal request.
 */
export async function submitRemovalRequest(
  id: number,
  payload?: { confirmation_reference?: string; notes?: string }
): Promise<ApiResponse<PrivacyRemovalRequestRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/removal-requests/${id}/submit`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload || {}),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to submit removal request', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error submitting request',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches statutory personal data rights requests (DPDP, GDPR, CCPA).
 */
export async function fetchRightsRequests(params?: {
  jurisdiction?: string;
  status?: string;
}): Promise<ApiResponse<PrivacyRightsRequestRecord[]>> {
  const startTime = performance.now();
  try {
    const queryParams = new URLSearchParams();
    if (params?.jurisdiction) queryParams.set('jurisdiction', params.jurisdiction);
    if (params?.status) queryParams.set('status', params.status);

    const url = `/api/v1/privacy/rights-requests${queryParams.toString() ? `?${queryParams.toString()}` : ''}`;
    const response = await apiFetch(url, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch rights requests', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching rights requests',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Creates a statutory personal data rights request (Right to Access, Erasure, Correction, Grievance).
 */
export async function createRightsRequest(payload: {
  request_type: string;
  target_organisation: string;
  target_jurisdiction: string;
  justification?: string;
}): Promise<ApiResponse<PrivacyRightsRequestRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/rights-requests', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to create rights request', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error creating rights request',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Updates a statutory rights request status or adds response notes.
 */
export async function updateRightsRequest(
  id: number,
  payload: {
    status?: string;
    response_notes?: string;
    external_reference?: string;
  }
): Promise<ApiResponse<PrivacyRightsRequestRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/rights-requests/${id}`, {
      method: 'PATCH',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to update rights request', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error updating rights request',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Applies a statutory extension to an active GDPR/CCPA rights request.
 */
export async function extendRightsRequest(
  id: number | string,
  extensionReason: string,
  extra?: {
    notification_date?: string;
    notification_method?: string;
    delivery_reference?: string;
    requested_months?: number;
  }
): Promise<ApiResponse<PrivacyRightsRequestRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/rights-requests/${id}/extend`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({
        extension_reason: extensionReason,
        notification_date: extra?.notification_date,
        notification_method: extra?.notification_method || 'manual_email',
        delivery_reference: extra?.delivery_reference,
        requested_months: extra?.requested_months || 2
      }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to extend rights request', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error extending rights request',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Fetches user consents.
 */
export async function fetchPrivacyConsents(status?: string): Promise<ApiResponse<PrivacyConsentRecord[]>> {
  const startTime = performance.now();
  try {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    const response = await apiFetch(`/api/v1/privacy/consents${query}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch consents', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching consents',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Records a new third-party consent grant for tracking.
 */
export async function recordPrivacyConsent(payload: {
  organisation_name: string;
  purpose_description: string;
  data_categories: string[];
  review_reminder_days?: number;
}): Promise<ApiResponse<PrivacyConsentRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/privacy/consents', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to record consent', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error recording consent',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Withdraws a previously granted consent.
 */
export async function withdrawPrivacyConsent(
  id: number,
  notes?: string
): Promise<ApiResponse<PrivacyConsentRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/consents/${id}/withdraw`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ withdrawal_notes: notes }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to withdraw consent', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error withdrawing consent',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Stage 2: Marks a consent withdrawal notice as dispatched to the external organisation.
 */
export async function dispatchPrivacyConsent(
  id: number | string,
  payload: { dispatch_method?: string; dispatch_reference?: string; notes?: string } = {}
): Promise<ApiResponse<PrivacyConsentRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/consents/${id}/dispatch`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to record consent dispatch', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error dispatching consent notice',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Stage 3: Confirms that an external organisation formally acknowledged and executed the consent revocation.
 */
export async function confirmExternalConsentRevocation(
  id: number | string,
  payload: { acknowledgment_reference: string; notes?: string }
): Promise<ApiResponse<PrivacyConsentRecord>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/privacy/consents/${id}/confirm-external`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to confirm external revocation', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error confirming external revocation',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Downloads a comprehensive privacy audit dossier in text or JSON format.
 */
export async function downloadPrivacyExport(format: 'json' | 'txt' = 'txt'): Promise<boolean> {
  try {
    const response = await apiFetch(`/api/v1/privacy/export?format=${format}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    if (!response.ok) {
      throw new Error(`Export download failed with status ${response.status}`);
    }
    const blob = await response.blob();
    const downloadUrl = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = downloadUrl;
    a.download = `IDGuard-Privacy-Dossier-${new Date().toISOString().slice(0, 10)}.${format}`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(downloadUrl);
    document.body.removeChild(a);
    return true;
  } catch (err) {
    console.error('Privacy export download error:', err);
    return false;
  }
}

// =============================================================================
// MODULE 07: ACCOUNT SECURITY MONITORING
// =============================================================================

/**
 * Retrieves the complete account security overview:
 * - Risk score and explainable active indicators
 * - Active sessions list with current session indicator
 * - Recognized devices cards
 * - Recent activity timeline
 * - Threat alerts
 * - Actionable security recommendations
 */
export async function fetchAccountSecurityOverview(unmask: boolean = false): Promise<ApiResponse<AccountSecurityOverviewData>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/account-security/overview?unmask=${unmask}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch account security overview', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error loading account security overview',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves chronological security activity events for the user.
 */
export async function fetchAccountSecurityActivity(limit: number = 50, type?: string, unmask: boolean = false): Promise<ApiResponse<AccountSecurityEventRecord[]>> {
  const startTime = performance.now();
  try {
    let url = `/api/v1/account-security/activity?limit=${limit}&unmask=${unmask}`;
    if (type) url += `&type=${encodeURIComponent(type)}`;
    const response = await apiFetch(url, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch security activity', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error loading activity history',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves recognized devices for the authenticated user.
 */
export async function fetchAccountSecurityDevices(): Promise<ApiResponse<UserKnownDeviceRecord[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/account-security/devices', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch recognized devices', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error loading recognized devices',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves account security threat alerts.
 */
export async function fetchAccountSecurityAlerts(unreadOnly: boolean = false): Promise<ApiResponse<AccountSecurityAlertRecord[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/account-security/alerts?unread=${unreadOnly}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch security alerts', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error loading security alerts',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Evaluates and retrieves the deterministic 0-100 risk score breakdown.
 */
export async function fetchAccountSecurityScore(): Promise<ApiResponse<AccountSecurityEvaluationData>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/account-security/score', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to calculate security score', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error computing security score',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves active sessions with current session identification.
 * Supports ?unmask=true for full IP addresses.
 */
export async function fetchAccountSecuritySessions(unmask: boolean = false): Promise<ApiResponse<AccountActiveSessionRecord[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/account-security/sessions?unmask=${unmask}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch active sessions', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error loading active sessions',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Revokes a remote session by ID. Enforces ownership and CSRF.
 */
export async function revokeAccountSession(sessionId: number): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/account-security/sessions/revoke', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ session_id: sessionId }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to revoke session', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error revoking session',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Revokes all other active sessions for the user, preserving current session.
 */
export async function revokeAllOtherAccountSessions(): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/account-security/sessions/revoke-all', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({}),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to revoke other sessions', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error revoking other sessions',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Marks a security alert as read.
 */
export async function markAccountSecurityAlertRead(alertId: number): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/account-security/alerts/${alertId}/read`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({}),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to mark alert as read', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error marking alert as read',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves first-party device identifier tokens for the user.
 */
export async function fetchAccountDeviceTokens(): Promise<ApiResponse<UserDeviceIdentifierRecord[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/account-security/device-tokens', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch device identifier tokens', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching device identifier tokens',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Revokes a first-party device identifier token by token ID.
 */
export async function revokeAccountDeviceToken(tokenId: number): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/account-security/device-tokens/${tokenId}/revoke`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to revoke device identifier token', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error revoking device identifier token',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves the user's configured IANA timezone.
 */
export async function fetchAccountTimezone(): Promise<ApiResponse<{ timezone: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/account-security/timezone', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch account timezone', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching account timezone',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Updates the user's configured IANA timezone.
 */
export async function updateAccountTimezone(timezone: string): Promise<ApiResponse<{ message: string }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/account-security/timezone', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ timezone }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to update account timezone', latencyMs };
    }
    return { data: body, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error updating account timezone',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// =============================================================================
// Module 09: Unified Explainable AI Risk Assessment API Client
// =============================================================================

/**
 * Retrieves the latest unified risk overview including posture and module coverage.
 */
export async function fetchUnifiedRiskOverview(): Promise<ApiResponse<UnifiedRiskOverviewData>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/risk/overview', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch unified risk overview', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching unified risk overview',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Triggers an on-demand re-evaluation of unified security posture across all 8 modules.
 */
export async function triggerUnifiedRiskAssessment(): Promise<ApiResponse<UnifiedRiskAssessmentSnapshot>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/risk/assess', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({}),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to trigger unified risk assessment', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error triggering risk assessment',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves chronological timeline of historical assessments.
 */
export async function fetchUnifiedRiskHistory(limit: number = 20): Promise<ApiResponse<UnifiedRiskAssessmentSnapshot[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/risk/history?limit=${limit}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch assessment history', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching assessment history',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves full details of a specific assessment snapshot by ID.
 */
export async function fetchUnifiedRiskAssessment(assessmentId: string): Promise<ApiResponse<UnifiedRiskAssessmentSnapshot>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/risk/assessments/${encodeURIComponent(assessmentId)}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch assessment details', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching assessment details',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves all normalized signals ingested during a specific assessment.
 */
export async function fetchUnifiedRiskSignals(assessmentId: string): Promise<ApiResponse<UnifiedRiskSignal[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/risk/assessments/${encodeURIComponent(assessmentId)}/signals`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch assessment signals', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching assessment signals',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves cross-module correlated evidence chains for a specific assessment.
 */
export async function fetchUnifiedRiskCorrelations(assessmentId: string): Promise<ApiResponse<UnifiedRiskEvidenceCorrelation[]>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/risk/assessments/${encodeURIComponent(assessmentId)}/correlations`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch assessment correlations', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching assessment correlations',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves real-time status and activity across all 8 modules.
 */
export async function fetchUnifiedModuleCoverage(): Promise<ApiResponse<Record<string, UnifiedModuleCoverageItem>>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/risk/module-coverage', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch module coverage', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching module coverage',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

/**
 * Retrieves active risk policy definition, domain weights, and correlation rules.
 */
export async function fetchUnifiedRiskPolicy(): Promise<ApiResponse<Record<string, any>>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/risk/policy', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch risk policy', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching risk policy',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// ============================================================================
// MODULE 10: UNIFIED THREAT ALERT CENTRE
// ============================================================================

export async function fetchAlerts(params?: {
  severity?: string;
  module?: string;
  status?: string;
  is_read?: boolean;
  search?: string;
  page?: number;
  page_size?: number;
}): Promise<ApiResponse<{ alerts: any[]; total: number; page: number; total_pages: number }>> {
  const startTime = performance.now();
  try {
    const qs = new URLSearchParams();
    if (params?.severity && params.severity !== 'all') qs.set('severity', params.severity);
    if (params?.module && params.module !== 'all') qs.set('module', params.module);
    if (params?.status && params.status !== 'all') qs.set('status', params.status);
    if (params?.is_read !== undefined) qs.set('is_read', String(params.is_read));
    if (params?.search) qs.set('search', params.search);
    if (params?.page) qs.set('page', String(params.page));
    if (params?.page_size) qs.set('page_size', String(params.page_size));

    const response = await apiFetch(`/api/v1/alerts?${qs.toString()}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch alerts', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching alerts',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function fetchAlertDetail(alertId: string | number): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/alerts/${alertId}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch alert detail', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching alert',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function acknowledgeAlert(alertId: string | number, explanation?: string): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/alerts/${alertId}/acknowledge`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ explanation }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to acknowledge alert', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error acknowledging alert',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function investigateAlert(alertId: string | number, explanation?: string): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/alerts/${alertId}/investigate`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ explanation }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to start investigation', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error moving alert to investigation',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function resolveAlert(alertId: string | number, explanation?: string): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/alerts/${alertId}/resolve`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ explanation }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to resolve alert', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error resolving alert',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function markFalsePositiveAlert(alertId: string | number, explanation?: string): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/alerts/${alertId}/false-positive`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ explanation }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to mark false positive', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error marking false positive',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function syncModuleAlerts(): Promise<ApiResponse<{ newly_synced_count: number; alerts: any[] }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/alerts/sync', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to sync alerts', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error syncing alerts',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function fetchAlertMetrics(): Promise<ApiResponse<Record<string, number>>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/alerts/metrics', {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch alert metrics', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching alert metrics',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// ============================================================================
// MODULE 11: INCIDENT CASE MANAGEMENT
// ============================================================================

export async function fetchIncidents(params?: {
  status?: string;
  severity?: string;
  category?: string;
  search?: string;
  page?: number;
  page_size?: number;
}): Promise<ApiResponse<{ incidents: any[]; total: number; page: number; total_pages: number }>> {
  const startTime = performance.now();
  try {
    const qs = new URLSearchParams();
    if (params?.status && params.status !== 'all') qs.set('status', params.status);
    if (params?.severity && params.severity !== 'all') qs.set('severity', params.severity);
    if (params?.category && params.category !== 'all') qs.set('category', params.category);
    if (params?.search) qs.set('search', params.search);
    if (params?.page) qs.set('page', String(params.page));
    if (params?.page_size) qs.set('page_size', String(params.page_size));

    const response = await apiFetch(`/api/v1/incidents?${qs.toString()}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch incidents', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching incidents',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function fetchIncidentDetail(incidentId: string | number): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/incidents/${incidentId}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch incident detail', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching incident',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function createIncident(payload: {
  title: string;
  category: string;
  severity: string;
  description?: string;
  alert_ids?: number[];
}): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/incidents', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to create incident', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error creating incident',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function openIncidentFromAlert(payload: {
  alert_id: string | number;
  title?: string;
  category?: string;
}): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/incidents/from-alert', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to open incident from alert', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error opening incident from alert',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function updateIncidentStatus(incidentId: string | number, status: string, notes?: string): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/incidents/${incidentId}`, {
      method: 'PATCH',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ status, notes }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to update incident', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error updating incident',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function linkAlertToIncident(
  incidentId: string | number,
  alertId: string | number,
  relationshipType: string = 'directly_linked_association',
  notes?: string
): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/incidents/${incidentId}/alerts`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ alert_id: alertId, relationship_type: relationshipType, notes }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to associate alert with incident', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error linking alert',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function removeAlertFromIncident(incidentId: string | number, alertId: string | number, reason: string): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/incidents/${incidentId}/alerts/${alertId}`, {
      method: 'DELETE',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ reason }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to remove alert from incident', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error removing alert',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function addIncidentNote(incidentId: string | number, title: string, note: string): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/incidents/${incidentId}/notes`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify({ title, note }),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to add incident note', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error adding note',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// ============================================================================
// MODULE 11: SECURE EVIDENCE CENTRE
// ============================================================================

export async function fetchEvidenceList(params?: {
  module?: string;
  origin?: string;
  incident_id?: number;
  search?: string;
  page?: number;
  page_size?: number;
}): Promise<ApiResponse<{ evidence: any[]; total: number; page: number; total_pages: number }>> {
  const startTime = performance.now();
  try {
    const qs = new URLSearchParams();
    if (params?.module && params.module !== 'all') qs.set('module', params.module);
    if (params?.origin && params.origin !== 'all') qs.set('origin', params.origin);
    if (params?.incident_id) qs.set('incident_id', String(params.incident_id));
    if (params?.search) qs.set('search', params.search);
    if (params?.page) qs.set('page', String(params.page));
    if (params?.page_size) qs.set('page_size', String(params.page_size));

    const response = await apiFetch(`/api/v1/evidence?${qs.toString()}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch evidence', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching evidence',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function fetchEvidenceDetail(evidenceId: string | number): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/evidence/${evidenceId}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch evidence detail', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching evidence detail',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function syncModuleEvidence(): Promise<ApiResponse<{ captured_count: number; evidence_items: any[] }>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/evidence/sync', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to sync evidence', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error syncing evidence',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function verifyEvidenceIntegrity(evidenceId: string | number): Promise<ApiResponse<{
  is_intact: boolean;
  integrity_outcome: string;
  sha256_checksum: string;
  last_verified_at: string;
  evidence: any;
}>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/evidence/${evidenceId}/verify`, {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to verify evidence integrity', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error verifying integrity',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function deleteEvidenceItem(evidenceId: string | number): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/evidence/${evidenceId}`, {
      method: 'DELETE',
      headers: getHeaders(true),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to delete evidence', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error deleting evidence',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// ============================================================================
// MODULE 11: SECURITY REPORT GENERATION
// ============================================================================

export async function fetchReportsList(page: number = 1, pageSize: number = 25): Promise<ApiResponse<{
  reports: any[];
  total: number;
  page: number;
  total_pages: number;
}>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/reports?page=${page}&page_size=${pageSize}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to fetch reports list', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error fetching reports list',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

export async function generateSecurityReport(payload: {
  report_scope: 'alert' | 'incident' | 'unified_assessment' | 'comprehensive_summary';
  target_reference_id?: string;
  report_format?: 'pdf' | 'json' | 'csv';
}): Promise<ApiResponse<any>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch('/api/v1/reports/generate', {
      method: 'POST',
      headers: getHeaders(true),
      credentials: 'include',
      body: JSON.stringify(payload),
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Failed to generate report', latencyMs };
    }
    return { data: body.data, latencyMs };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error generating report',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}

// ============================================================================
// GLOBAL SEARCH API CLIENT (MILESTONE 16.1)
// ============================================================================

/**
 * Executes multi-tenant-isolated global search across user alerts, incidents,
 * reports, evidence records, phishing scans, and platform navigation modules.
 */
export async function searchGlobal(query: string, limit: number = 15): Promise<ApiResponse<SearchApiResponse>> {
  const startTime = performance.now();
  try {
    const response = await apiFetch(`/api/v1/search?q=${encodeURIComponent(query)}&limit=${limit}`, {
      method: 'GET',
      headers: getHeaders(false),
      credentials: 'include',
    });
    const latencyMs = Math.round(performance.now() - startTime);
    const body = await response.json();
    if (!response.ok) {
      return { error: body.message || 'Search request failed', latencyMs };
    }
    return {
      data: {
        query: body.query || query,
        count: body.count || 0,
        data: body.data || [],
      },
      latencyMs,
    };
  } catch (err: unknown) {
    return {
      error: err instanceof Error ? err.message : 'Network error executing search',
      latencyMs: Math.round(performance.now() - startTime),
    };
  }
}






