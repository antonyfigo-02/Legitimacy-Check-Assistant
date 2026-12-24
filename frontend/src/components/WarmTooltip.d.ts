import React from 'react';

export interface WarmTooltipProps {
  children: React.ReactElement;
  content: React.ReactNode;
  side?: 'top' | 'bottom' | 'left' | 'right';
  gap?: number;
  size?: 'sm' | 'md' | 'lg';
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  delay?: number;
  closeDelay?: number;
  disabled?: boolean;
  arrow?: boolean;
  className?: string;
}

declare const WarmTooltip: React.FC<WarmTooltipProps>;
export default WarmTooltip;
