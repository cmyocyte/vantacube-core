import { FC, ReactNode } from 'react';
import { Clock, CheckCircle2, XCircle, AlertCircle, Lock, Loader2 } from 'lucide-react';
import { cn } from '../../lib/cn';

export type StatusPillVariant =
  | 'pending'
  | 'success'
  | 'error'
  | 'warning'
  | 'encrypted'
  | 'neutral'
  | 'processing';

interface StatusPillProps {
  variant: StatusPillVariant;
  children: ReactNode;
  icon?: boolean;
  className?: string;
  size?: 'sm' | 'md';
}

const variantClasses: Record<StatusPillVariant, string> = {
  pending: 'nexus-pill-pending',
  success: 'nexus-pill-success',
  error: 'nexus-pill-error',
  warning: 'bg-nexus-warning-muted text-nexus-warning',
  encrypted: 'nexus-pill-encrypted',
  neutral: 'nexus-pill-neutral',
  processing: 'bg-nexus-accent-muted text-nexus-accent',
};

const variantIcons: Record<StatusPillVariant, FC<{ className?: string }>> = {
  pending: Clock,
  success: CheckCircle2,
  error: XCircle,
  warning: AlertCircle,
  encrypted: Lock,
  neutral: () => null,
  processing: ({ className }) => <Loader2 className={cn('animate-spin', className)} />,
};

const sizeClasses = {
  sm: 'px-2 py-0.5 text-xs',
  md: 'px-2.5 py-1 text-xs',
};

export const StatusPill: FC<StatusPillProps> = ({
  variant,
  children,
  icon = true,
  className,
  size = 'md',
}) => {
  const Icon = variantIcons[variant];

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full font-medium',
        variantClasses[variant],
        sizeClasses[size],
        className
      )}
    >
      {icon && Icon && <Icon className="h-3 w-3" />}
      {children}
    </span>
  );
};

// Convenience components for common statuses
export const PendingPill: FC<{ children?: ReactNode; className?: string }> = ({
  children = 'Pending',
  className,
}) => (
  <StatusPill variant="pending" className={className}>
    {children}
  </StatusPill>
);

export const SuccessPill: FC<{ children?: ReactNode; className?: string }> = ({
  children = 'Success',
  className,
}) => (
  <StatusPill variant="success" className={className}>
    {children}
  </StatusPill>
);

export const ErrorPill: FC<{ children?: ReactNode; className?: string }> = ({
  children = 'Error',
  className,
}) => (
  <StatusPill variant="error" className={className}>
    {children}
  </StatusPill>
);

export const EncryptedPill: FC<{ children?: ReactNode; className?: string }> = ({
  children = 'Encrypted',
  className,
}) => (
  <StatusPill variant="encrypted" className={className}>
    {children}
  </StatusPill>
);
