import React from 'react';

export interface StepItem {
  title?: string;
  description?: string;
  content?: React.ReactNode;
  icon?: React.ReactNode;
}

export interface StepperProps {
  steps?: StepItem[];
  initialStep?: number;
  currentStep?: number;
  onStepChange?: (step: number) => void;
  onFinalStepCompleted?: () => void;
  stepCircleContainerClassName?: string;
  stepContainerClassName?: string;
  contentClassName?: string;
  footerClassName?: string;
  backButtonText?: string;
  nextButtonText?: string;
  completeButtonText?: string;
  theme?: 'dark' | 'light';
  frame?: boolean;
  width?: string | number;
  style?: React.CSSProperties;
  children?: React.ReactNode;
}

export declare const Step: React.FC<{ children?: React.ReactNode }>;
declare const Stepper: React.FC<StepperProps>;
export default Stepper;
