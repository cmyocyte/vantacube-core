import { FC, ReactNode } from 'react';
import { motion, HTMLMotionProps } from 'framer-motion';
import { cn } from '../../lib/cn';

type CardVariant = 'default' | 'elevated' | 'glass' | 'bordered';

interface NexusCardProps extends Omit<HTMLMotionProps<'div'>, 'children'> {
  children: ReactNode;
  variant?: CardVariant;
  className?: string;
  hover?: boolean;
  glow?: boolean;
}

const variantClasses: Record<CardVariant, string> = {
  default: 'nexus-card',
  elevated: 'nexus-card-elevated',
  glass: 'bg-nexus-bg-secondary/50 backdrop-blur-xl border border-nexus-border rounded-xl',
  bordered: 'bg-transparent border border-nexus-border rounded-xl',
};

export const NexusCard: FC<NexusCardProps> = ({
  children,
  variant = 'default',
  className,
  hover = false,
  glow = false,
  ...motionProps
}) => {
  return (
    <motion.div
      className={cn(
        variantClasses[variant],
        hover && 'transition-all duration-200 hover:border-nexus-border-strong hover:shadow-lg',
        glow && 'hover:shadow-nexus-accent/10',
        className
      )}
      whileHover={hover ? { scale: 1.005 } : undefined}
      {...motionProps}
    >
      {children}
    </motion.div>
  );
};

// Card Header component
interface CardHeaderProps {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  className?: string;
}

export const CardHeader: FC<CardHeaderProps> = ({
  title,
  subtitle,
  action,
  className,
}) => (
  <div className={cn('flex items-center justify-between mb-4', className)}>
    <div>
      <h3 className="text-sm font-semibold text-nexus-text-primary uppercase tracking-wider">
        {title}
      </h3>
      {subtitle && (
        <p className="text-xs text-nexus-text-muted mt-0.5">{subtitle}</p>
      )}
    </div>
    {action && <div>{action}</div>}
  </div>
);

// Card Content component
export const CardContent: FC<{ children: ReactNode; className?: string }> = ({
  children,
  className,
}) => <div className={cn('space-y-4', className)}>{children}</div>;

// Card Footer component
export const CardFooter: FC<{ children: ReactNode; className?: string }> = ({
  children,
  className,
}) => (
  <div className={cn('mt-4 pt-4 border-t border-nexus-border', className)}>
    {children}
  </div>
);
