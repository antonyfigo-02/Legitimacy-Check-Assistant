import React from 'react';

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: 'critical' | 'warning' | 'info' | 'safe' | 'neutral' | 'primary';
  size?: 'sm' | 'md';
  dot?: boolean;
  icon?: React.ReactNode;
}

export const Badge: React.FC<BadgeProps> = ({
  children,
  variant = 'neutral',
  size = 'md',
  dot = false,
  icon,
  className = '',
  ...props
}) => {
  return (
    <span
      className={`ds-badge ds-badge-${variant} ds-badge-${size} ${className}`}
      {...props}
    >
      {dot && <span className="ds-badge-dot" />}
      {icon && <span className="ds-badge-icon">{icon}</span>}
      <span className="ds-badge-text">{children}</span>
    </span>
  );
};

