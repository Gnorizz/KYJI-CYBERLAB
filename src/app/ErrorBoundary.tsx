import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Button } from '@/components/ui/Button';
import { ErrorState } from '@/components/ui/StatePanel';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<Props, State> {
  override state: State = {
    hasError: false,
    message: '',
  };

  static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      message: error.message || 'An unexpected rendering error occurred.',
    };
  }

  override componentDidCatch(_error: Error, _errorInfo: ErrorInfo): void {
    // Renderer intentionally avoids logging sensitive component props.
  }

  private readonly handleReload = () => {
    window.location.reload();
  };

  override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-canvas p-8 flex items-center justify-center">
          <div className="w-full max-w-xl">
            <ErrorState
              title="Interface error"
              description="KYJI CYBERLAB encountered an unexpected renderer error. Local data stored by the desktop process is unaffected."
              detail={this.state.message}
              action={
                <Button variant="primary" size="sm" onClick={this.handleReload}>
                  Reload interface
                </Button>
              }
            />
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
