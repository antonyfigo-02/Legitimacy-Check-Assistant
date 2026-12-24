import React from 'react';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'outline' | 'danger' | 'ghost';
  size?: 'sm' | 'md' | 'lg';
  icon?: React.ReactNode;
  iconPosition?: 'left' | 'right';
  loading?: boolean;
}

export const Button: React.FC<ButtonProps> = ({
  children,
  variant = 'primary',
  size = 'md',
  icon,
  iconPosition = 'left',
  loading = false,
  disabled,
  className = '',
  ...props
}) => {
  return (
    <button
      className={`ds-btn ds-btn-${variant} ds-btn-${size} ${loading ? 'ds-btn-loading' : ''} ${className}`}
      disabled={disabled || loading}
      {...props}
    >
      {loading && <span className="ds-btn-spinner" />}
      {!loading && icon && iconPosition === 'left' && <span className="ds-btn-icon">{icon}</span>}
      <span className="ds-btn-text">{children}</span>
      {!loading && icon && iconPosition === 'right' && <span className="ds-btn-icon">{icon}</span>}
    </button>
  );
};

