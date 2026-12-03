import React from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface State {
  hasError: boolean;
  message: string;
}

export class PageErrorBoundary extends React.Component<
  { pageName: string; children: React.ReactNode },
  State
> {
  constructor(props: { pageName: string; children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      message: error?.message || 'An unexpected rendering error occurred.',
    };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error(`[SecAssess ErrorBoundary: ${this.props.pageName}]`, error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="max-w-xl mx-auto my-12 rounded-xl border border-red-500/40 bg-slate-900/90 p-6 text-slate-100"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
            <div className="flex-1 min-w-0">
              <h2 className="text-base font-semibold text-white">
                {this.props.pageName} encountered an error
              </h2>
              <p className="mt-1 text-sm text-slate-300">{this.state.message}</p>
              <button
                type="button"
                onClick={() => this.setState({ hasError: false, message: '' })}
                className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Try reloading section
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
