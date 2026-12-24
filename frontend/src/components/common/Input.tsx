import React from 'react';

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  helperText?: string;
  error?: string;
  leftIcon?: React.ReactNode;
  rightIcon?: React.ReactNode;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(({
  label,
  helperText,
  error,
  leftIcon,
  rightIcon,
  className = '',
  id,
  ...props
}, ref) => {
  const inputId = id || (label ? `input-${label.toLowerCase().replace(/\s+/g, '-')}` : undefined);

  return (
    <div className={`ds-form-group ${error ? 'ds-form-group-error' : ''} ${className}`}>
      {label && (
        <label htmlFor={inputId} className="ds-label">
          {label}
        </label>
      )}
      <div className="ds-input-wrapper">
        {leftIcon && <span className="ds-input-icon ds-input-icon-left">{leftIcon}</span>}
        <input
          id={inputId}
          ref={ref}
          className={`ds-input ${leftIcon ? 'ds-input-has-left' : ''} ${rightIcon ? 'ds-input-has-right' : ''}`}
          {...props}
        />
        {rightIcon && <span className="ds-input-icon ds-input-icon-right">{rightIcon}</span>}
      </div>
      {error && <span className="ds-error-text">{error}</span>}
      {!error && helperText && <span className="ds-helper-text">{helperText}</span>}
    </div>
  );
});

Input.displayName = 'Input';

export interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string;
  helperText?: string;
  error?: string;
}

export const Textarea = React.forwardRef<HTMLTextAreaElement, TextareaProps>(({
  label,
  helperText,
  error,
  className = '',
  id,
  ...props
}, ref) => {
  const textareaId = id || (label ? `textarea-${label.toLowerCase().replace(/\s+/g, '-')}` : undefined);

  return (
    <div className={`ds-form-group ${error ? 'ds-form-group-error' : ''} ${className}`}>
      {label && (
        <label htmlFor={textareaId} className="ds-label">
          {label}
        </label>
      )}
      <textarea
        id={textareaId}
        ref={ref}
        className="ds-textarea"
        {...props}
      />
      {error && <span className="ds-error-text">{error}</span>}
      {!error && helperText && <span className="ds-helper-text">{helperText}</span>}
    </div>
  );
});

Textarea.displayName = 'Textarea';

