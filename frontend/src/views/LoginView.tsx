import React, { useState } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Button } from '../components/common/Button';
import { Badge } from '../components/common/Badge';
import { Shield, Lock, Mail, Eye, EyeOff, AlertTriangle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { NavigationItemKey } from '../types';
import { isBackendConfigured } from '../services/api';

interface LoginViewProps {
  onNavigate: (view: NavigationItemKey) => void;
}

export const LoginView: React.FC<LoginViewProps> = ({ onNavigate }) => {
  const { login } = useAuth();
  const [email, setEmail] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email.trim() || !password) {
      setErrorMessage('Please enter both your email address and password.');
      return;
    }
    setErrorMessage(null);
    setIsSubmitting(true);

    const result = await login(email, password);
    setIsSubmitting(false);

    if (result.success) {
      onNavigate('dashboard');
    } else {
      setErrorMessage(result.error || 'Authentication failed. Please verify your credentials.');
    }
  };

  const handleFillDemo = () => {
    setEmail('officer@idguard.local');
    setPassword('Secur1ty_P@ssw0rd!');
    setErrorMessage(null);
  };

  return (
    <div className="auth-page-container">
      <div className="auth-card-wrapper">
        <div className="auth-header-brand">
          <div className="auth-logo-box">
            <Shield size={28} className="text-primary-blue" />
          </div>
          <h2 className="auth-title">Sign in to IDGuard</h2>
          <p className="auth-subtitle">
            Enterprise Digital Identity Verification & Threat Intelligence Platform
          </p>
        </div>

        <Card>
          <CardHeader
            title="Account Authentication"
            subtitle="Enter your verified corporate credentials"
            action={<Badge variant="info" size="sm">Argon2id Protected</Badge>}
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
                  <strong>Backend Connection Pending:</strong> Live user authentication requires the Flask backend (scheduled for Milestone 20). The frontend is published for public exploration.
                </div>
              )}
              {errorMessage && (
                <div className="scan-validation-error" style={{ marginBottom: '14px' }}>
                  <AlertTriangle size={16} />
                  <span>{errorMessage}</span>
                </div>
              )}

              <div className="form-group">
                <label className="ds-label">Corporate Email Address</label>
                <div className="input-with-icon">
                  <Mail size={16} className="input-icon-left text-muted" />
                  <input
                    type="email"
                    className="ds-input with-left-icon"
                    placeholder="name@company.com"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      if (errorMessage) setErrorMessage(null);
                    }}
                    autoComplete="email"
                    required
                  />
                </div>
              </div>

              <div className="form-group">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <label className="ds-label">Password</label>
                </div>
                <div className="input-with-icon">
                  <Lock size={16} className="input-icon-left text-muted" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    className="ds-input with-left-icon with-right-icon"
                    placeholder="Enter account password"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      if (errorMessage) setErrorMessage(null);
                    }}
                    autoComplete="current-password"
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

              <div style={{ marginTop: '16px' }}>
                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  style={{ width: '100%' }}
                  loading={isSubmitting}
                >
                  {isSubmitting ? 'Verifying Session...' : 'Sign In Securely'}
                </Button>
              </div>

              <div style={{ marginTop: '12px' }}>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  style={{ width: '100%' }}
                  onClick={handleFillDemo}
                >
                  Quick Fill Test Credentials (officer@idguard.local)
                </Button>
              </div>

              <div className="auth-switch-row">
                <span>Don't have an IDGuard account?</span>
                <button
                  type="button"
                  className="auth-link-btn"
                  onClick={() => onNavigate('register')}
                >
                  Create Account
                </button>
              </div>
            </form>
          </CardBody>
        </Card>
      </div>
    </div>
  );
};
