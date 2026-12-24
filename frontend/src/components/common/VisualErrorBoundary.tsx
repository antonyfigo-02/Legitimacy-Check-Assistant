import { Component, ErrorInfo, ReactNode } from 'react';

interface Props {
  children: ReactNode;
  fallback?: ReactNode;
}

interface State {
  hasError: boolean;
  error?: Error;
}

export class VisualErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.warn('[IDGuard Visual] WebGL/Canvas initialization caught by boundary:', error, errorInfo);
  }

  public render() {
    if (this.state.hasError) {
      return this.props.fallback || (
        <div className="visual-fallback-placeholder" style={{
          width: '100%',
          height: '100%',
          minHeight: '200px',
          background: 'radial-gradient(circle at center, rgba(82, 39, 255, 0.25) 0%, rgba(14, 7, 37, 0.8) 100%)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: '#CBD5E1',
          fontSize: '0.8125rem'
        }}>
          <span>Static Preview Mode</span>
        </div>
      );
    }

    return this.props.children;
  }
}

export default VisualErrorBoundary;
