import React from 'react';
import StatusMark from '../StatusMark';

export type ProcessState = 'pending' | 'running' | 'done' | 'failed' | 'cancelled';

interface ProcessingStatusProps {
  status: ProcessState;
  progress?: number;
  label?: string;
  size?: number;
  doneColor?: string;
  errorColor?: string;
  color?: string;
  className?: string;
  style?: React.CSSProperties;
}

export const ProcessingStatus: React.FC<ProcessingStatusProps> = ({
  status,
  progress,
  label,
  size = 18,
  doneColor = '#059669',
  errorColor = '#DC2626',
  color = '#2563EB',
  className = '',
  style
}) => {
  return (
    <div
      className={`processing-status-wrapper ${className}`}
      style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', ...style }}
    >
      <StatusMark
        status={status}
        progress={progress}
        size={size}
        doneColor={doneColor}
        errorColor={errorColor}
        color={color}
      />
      {label && (
        <span
          className="processing-status-label"
          style={{
            fontSize: '0.8125rem',
            fontWeight: 500,
            color:
              status === 'done'
                ? doneColor
                : status === 'failed'
                ? errorColor
                : status === 'running'
                ? color
                : 'var(--color-text-muted, #64748B)'
          }}
        >
          {label}
        </span>
      )}
    </div>
  );
};

export default ProcessingStatus;

