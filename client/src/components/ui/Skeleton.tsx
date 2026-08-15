import { FC } from 'react';
import { cn } from '../../lib/cn';

interface SkeletonProps {
  className?: string;
  variant?: 'default' | 'shimmer';
}

export const Skeleton: FC<SkeletonProps> = ({
  className,
  variant = 'default',
}) => {
  return (
    <div
      className={cn(
        variant === 'shimmer' ? 'nexus-skeleton-shimmer' : 'nexus-skeleton',
        className
      )}
    />
  );
};

interface SkeletonTextProps {
  lines?: number;
  className?: string;
  lastLineWidth?: string;
}

export const SkeletonText: FC<SkeletonTextProps> = ({
  lines = 3,
  className,
  lastLineWidth = '75%',
}) => {
  return (
    <div className={cn('space-y-2', className)}>
      {Array.from({ length: lines }).map((_, i) => (
        <Skeleton
          key={i}
          className={cn(
            'h-4',
            i === lines - 1 ? `w-[${lastLineWidth}]` : 'w-full'
          )}
          variant="shimmer"
        />
      ))}
    </div>
  );
};

export const SkeletonCard: FC<{ className?: string }> = ({ className }) => {
  return (
    <div className={cn('nexus-card p-4 space-y-4', className)}>
      <div className="flex items-center gap-3">
        <Skeleton className="h-10 w-10 rounded-full" variant="shimmer" />
        <div className="flex-1 space-y-2">
          <Skeleton className="h-4 w-1/3" variant="shimmer" />
          <Skeleton className="h-3 w-1/4" variant="shimmer" />
        </div>
      </div>
      <Skeleton className="h-20 w-full" variant="shimmer" />
      <div className="flex gap-2">
        <Skeleton className="h-8 flex-1" variant="shimmer" />
        <Skeleton className="h-8 flex-1" variant="shimmer" />
      </div>
    </div>
  );
};

export const SkeletonRow: FC<{ className?: string }> = ({ className }) => {
  return (
    <div className={cn('flex items-center gap-4 p-3', className)}>
      <Skeleton className="h-8 w-8 rounded" variant="shimmer" />
      <div className="flex-1 space-y-2">
        <Skeleton className="h-4 w-24" variant="shimmer" />
        <Skeleton className="h-3 w-16" variant="shimmer" />
      </div>
      <Skeleton className="h-6 w-20" variant="shimmer" />
    </div>
  );
};
