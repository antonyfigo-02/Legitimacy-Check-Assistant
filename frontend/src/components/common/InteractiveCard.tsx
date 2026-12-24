import React from 'react';
import SpotlightCard from '../SpotlightCard';

interface InteractiveCardProps extends React.HTMLAttributes<HTMLDivElement> {
  children: React.ReactNode;
  className?: string;
  spotlightColor?: string;
  theme?: 'dark' | 'light';
  intensity?: number;
  onClick?: () => void;
  style?: React.CSSProperties;
}

export const InteractiveCard: React.FC<InteractiveCardProps> = ({
  children,
  className = '',
  spotlightColor = 'rgba(23, 92, 211, 0.12)',
  theme = 'light',
  intensity = 0.35,
  onClick,
  style,
  ...rest
}) => {
  return (
    <SpotlightCard
      className={`interactive-card-wrapper ${className}`}
      spotlightColor={spotlightColor}
      theme={theme}
      intensity={intensity}
      spotlightSize={260}
      onClick={onClick}
      style={{
        cursor: onClick ? 'pointer' : 'default',
        borderRadius: '12px',
        ...style
      }}
      {...rest}
    >
      {children}
    </SpotlightCard>
  );
};

export default InteractiveCard;

