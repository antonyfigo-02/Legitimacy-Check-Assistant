import React from 'react';
import Magnet from '../Magnet';

interface InteractiveActionProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  children: React.ReactNode;
  magnetStrength?: number;
  disabled?: boolean;
  className?: string;
  wrapperClassName?: string;
}

export const InteractiveAction: React.FC<InteractiveActionProps> = ({
  children,
  magnetStrength = 1.3,
  disabled = false,
  className = '',
  wrapperClassName = '',
  ...btnProps
}) => {
  if (disabled) {
    return (
      <button className={className} disabled {...btnProps}>
        {children}
      </button>
    );
  }

  return (
    <Magnet
      magnetStrength={magnetStrength}
      padding={35}
      wrapperClassName={`interactive-action-magnet ${wrapperClassName}`}
    >
      <button className={className} {...btnProps}>
        {children}
      </button>
    </Magnet>
  );
};

export default InteractiveAction;

