import React from 'react';
import AnimatedContent from '../AnimatedContent';

interface PageTransitionProps {
  children: React.ReactNode;
  className?: string;
  distance?: number;
  direction?: 'vertical' | 'horizontal';
  duration?: number;
}

export const PageTransition: React.FC<PageTransitionProps> = ({
  children,
  className = '',
  distance = 20,
  direction = 'vertical',
  duration = 0.45,
}) => {
  return (
    <AnimatedContent
      distance={distance}
      direction={direction}
      duration={duration}
      ease="power2.out"
      trigger="mount"
      className={`page-transition-container ${className}`}
    >
      {children}
    </AnimatedContent>
  );
};

export default PageTransition;

