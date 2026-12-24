import React from 'react';
import WarmTooltip from '../WarmTooltip';

interface AccessibleTooltipProps {
  children: React.ReactElement;
  content: React.ReactNode;
  side?: 'top' | 'bottom' | 'left' | 'right';
  size?: 'sm' | 'md' | 'lg';
  delay?: number;
  disabled?: boolean;
  className?: string;
}

export const AccessibleTooltip: React.FC<AccessibleTooltipProps> = ({
  children,
  content,
  side = 'top',
  size = 'md',
  delay = 180,
  disabled = false,
  className = ''
}) => {
  if (!content || disabled) {
    return children;
  }

  return (
    <WarmTooltip
      content={content}
      side={side}
      size={size}
      delay={delay}
      className={className}
    >
      {children}
    </WarmTooltip>
  );
};

export default AccessibleTooltip;

