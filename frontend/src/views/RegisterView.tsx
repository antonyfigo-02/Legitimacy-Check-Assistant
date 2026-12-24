import React, { useState } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Button } from '../components/common/Button';
import { Badge } from '../components/common/Badge';
import { Shield, Lock, Mail, User, Eye, EyeOff, AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { NavigationItemKey } from '../types';
import { isBackendConfigured } from '../services/api';

interface RegisterViewProps {
  onNavigate: (view: NavigationItemKey) => void;
}

export const RegisterView: React.FC<RegisterViewProps> = ({ onNavigate }) => {
  const { register } = useAuth();
  const [fullName, setFullName] = useState<string>('');
  const [email, setEmail] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Real-time strength checks
  const hasMinLength = password.length >= 8;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSpecial = /[!@#$%^&*(),.?":{}|<>\-_=+\\/~`]/.test(password);
  const isMatch = password.length > 0 && password === confirmPassword;

  const isFormValid =
    fullName.trim().length >= 2 &&
    email.includes('@') &&
    hasMinLength &&
    hasUpper &&
    hasLower &&
    hasNumber &&
    hasSpecial &&
    isMatch;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isFormValid) {
      if (!isMatch) {
        setErrorMessage('Passwords do not match.');
      } else {
        setErrorMessage('Please ensure your password meets all complexity requirements.');
      }
      return;
    }

    setErrorMessage(null);
    setIsSubmitting(true);

    const result = await register(fullName, email, password, confirmPassword);
    setIsSubmitting(false);

    if (result.success) {
      setSuccessMessage('Account created successfully! Redirecting to login...');
      setTimeout(() => {
        onNavigate('login');
      }, 1500);
    } else {
      setErrorMessage(result.error || 'Registration failed.');
    }
  };

  return (
    <div className="auth-page-container">
      <div className="auth-card-wrapper">
        <div className="auth-header-brand">
          <div className="auth-logo-box">
            <Shield size={28} className="text-primary-blue" />
          </div>
          <h2 className="auth-title">Create IDGuard Account</h2>
          <p className="auth-subtitle">
            Secure Digital Identity Verification & Cybersecurity Platform
          </p>
        </div>

        <Card>
          <CardHeader
            title="User Registration"
            subtitle="All passwords hashed with Argon2id cryptographic parameters"
            action={<Badge variant="safe" size="sm">Strict Security</Badge>}
          />
          <CardBody>
            <form onSubmit={handleSubmit} className="auth-form-stack">
              {!isBackendConfigured() && (
                <div style={{
                  padding: '10px 14px',
                  backgroundColor: '#EFF6FF',
                  border: '1px solid #BFDBFE',
                  borderRadius: '6px',
                  fontSize: '0.8125rem',
                  color: '#1E40AF',
                  marginBottom: '14px',
                  lineHeight: '1.4'
                }}>
                  <strong>Backend Connection Pending:</strong> User account registration requires the Flask backend (scheduled for Milestone 20). The frontend is published for public exploration.
                </div>
              )}
              {errorMessage && (
                <div className="scan-validation-error" style={{ marginBottom: '14px' }}>
                  <AlertTriangle size={16} />
                  <span>{errorMessage}</span>
                </div>
              )}

              {successMessage && (
                <div style={{ padding: '10px 14px', background: '#F0FDF4', border: '1px solid #BBF7D0', borderRadius: '6px', color: '#166534', fontSize: '0.8125rem', display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '14px' }}>
                  <CheckCircle2 size={16} />
                  <span>{successMessage}</span>
                </div>
              )}

              <div className="form-group">
                <label className="ds-label">Full Name</label>
                <div className="input-with-icon">
                  <User size={16} className="input-icon-left text-muted" />
                  <input
                    type="text"
                    className="ds-input with-left-icon"
                    placeholder="e.g. Alex Vance"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    required
                  />
                </div>
              </div>

              <div className="form-group">
                <label className="ds-label">Corporate Email Address</label>
                <div className="input-with-icon">
                  <Mail size={16} className="input-icon-left text-muted" />
                  <input
                    type="email"
                    className="ds-input with-left-icon"
                    placeholder="name@company.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                  />
                </div>
              </div>

              <div className="form-group">
                <label className="ds-label">Password</label>
                <div className="input-with-icon">
                  <Lock size={16} className="input-icon-left text-muted" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    className="ds-input with-left-icon with-right-icon"
                    placeholder="Create a strong password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                  />
                  <button
                    type="button"
                    className="input-icon-right-btn"
                    onClick={() => setShowPassword(!showPassword)}
                    tabIndex={-1}
                  >
                    {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>

              <div className="form-group">
                <label className="ds-label">Confirm Password</label>
                <div className="input-with-icon">
                  <Lock size={16} className="input-icon-left text-muted" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    className="ds-input with-left-icon"
                    placeholder="Confirm password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    required
                  />
                </div>
              </div>

              {/* Password Requirements Checklist */}
              <div className="password-checklist-box">
                <span className="checklist-heading">Password Complexity Rules:</span>
                <div className="checklist-grid">
                  <div className={`rule-item ${hasMinLength ? 'rule-met' : ''}`}>
                    {hasMinLength ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                    <span>At least 8 characters</span>
                  </div>
                  <div className={`rule-item ${hasUpper ? 'rule-met' : ''}`}>
                    {hasUpper ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                    <span>One uppercase letter</span>
                  </div>
                  <div className={`rule-item ${hasNumber ? 'rule-met' : ''}`}>
                    {hasNumber ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                    <span>One numeric digit</span>
                  </div>
                  <div className={`rule-item ${hasSpecial ? 'rule-met' : ''}`}>
                    {hasSpecial ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                    <span>One special character</span>
                  </div>
                  <div className={`rule-item ${isMatch ? 'rule-met' : ''}`}>
                    {isMatch ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                    <span>Passwords match</span>
                  </div>
                </div>
              </div>

              <div style={{ marginTop: '16px' }}>
                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  style={{ width: '100%' }}
                  loading={isSubmitting}
                  disabled={!isFormValid || isSubmitting}
                >
                  {isSubmitting ? 'Creating Account...' : 'Complete Registration'}
                </Button>
              </div>

              <div className="auth-switch-row">
                <span>Already have an account?</span>
                <button
                  type="button"
                  className="auth-link-btn"
                  onClick={() => onNavigate('login')}
                >
                  Sign in
                </button>
              </div>
            </form>
          </CardBody>
        </Card>
      </div>
    </div>
  );
};
