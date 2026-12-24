import React from 'react';
import { Check } from 'lucide-react';

export interface WorkflowStepItem {
  id: string | number;
  label: string;
  description?: string;
  icon?: React.ReactNode;
}

export interface WorkflowStepperProps {
  steps: WorkflowStepItem[];
  currentStep: number; // 1-based index
  onStepClick?: (stepIndex: number) => void;
  className?: string;
  style?: React.CSSProperties;
}

export const WorkflowStepper: React.FC<WorkflowStepperProps> = ({
  steps,
  currentStep,
  onStepClick,
  className = '',
  style
}) => {
  return (
    <div className={`workflow-stepper-container ${className}`} style={style}>
      <div className="workflow-stepper-track">
        {steps.map((step, idx) => {
          const stepNumber = idx + 1;
          const isCompleted = stepNumber < currentStep;
          const isCurrent = stepNumber === currentStep;
                    return (
            <React.Fragment key={step.id || idx}>
              <div
                className={`workflow-step-node ${
                  isCompleted ? 'step-completed' : isCurrent ? 'step-current' : 'step-upcoming'
                } ${onStepClick ? 'step-clickable' : ''}`}
                onClick={() => onStepClick && onStepClick(stepNumber)}
                role={onStepClick ? 'button' : undefined}
                tabIndex={onStepClick ? 0 : undefined}
                aria-current={isCurrent ? 'step' : undefined}
              >
                <div className="workflow-step-badge">
                  {isCompleted ? (
                    <Check size={14} strokeWidth={2.6} className="workflow-step-check" />
                  ) : step.icon ? (
                    step.icon
                  ) : (
                    <span>{stepNumber}</span>
                  )}
                </div>
                <div className="workflow-step-content">
                  <span className="workflow-step-label">{step.label}</span>
                  {step.description && (
                    <span className="workflow-step-desc">{step.description}</span>
                  )}
                </div>
              </div>

              {idx < steps.length - 1 && (
                <div
                  className={`workflow-step-connector ${
                    stepNumber < currentStep ? 'connector-filled' : 'connector-empty'
                  }`}
                  aria-hidden="true"
                />
              )}
            </React.Fragment>
          );
        })}
      </div>
    </div>
  );
};

export default WorkflowStepper;
