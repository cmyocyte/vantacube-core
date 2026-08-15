import { useCallback, useEffect, useState, useRef, FC } from 'react';

interface ResizeHandleProps {
  onResize: (delta: number) => void;
  direction?: 'horizontal' | 'vertical';
}

export const ResizeHandle: FC<ResizeHandleProps> = ({ onResize, direction = 'horizontal' }) => {
  const [isDragging, setIsDragging] = useState(false);
  const startPosRef = useRef(0);

  const handleMouseDown = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
    startPosRef.current = direction === 'horizontal' ? e.clientX : e.clientY;
    document.body.style.cursor = direction === 'horizontal' ? 'col-resize' : 'row-resize';
    document.body.style.userSelect = 'none';
  }, [direction]);

  useEffect(() => {
    if (!isDragging) return;

    const handleMouseMove = (e: MouseEvent) => {
      e.preventDefault();
      const currentPos = direction === 'horizontal' ? e.clientX : e.clientY;
      const delta = currentPos - startPosRef.current;
      if (delta !== 0) {
        onResize(delta);
        startPosRef.current = currentPos;
      }
    };

    const handleMouseUp = () => {
      setIsDragging(false);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };

    document.addEventListener('mousemove', handleMouseMove, { passive: false });
    document.addEventListener('mouseup', handleMouseUp);

    return () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
  }, [isDragging, onResize, direction]);

  if (direction === 'vertical') {
    return (
      <div
        className={`h-2 cursor-row-resize flex items-center justify-center group relative z-10 ${
          isDragging ? 'bg-t-accent/20' : 'hover:bg-t-accent/10'
        }`}
        onMouseDown={handleMouseDown}
      >
        <div className={`flex items-center gap-0.5 transition-opacity ${
          isDragging ? 'opacity-100' : 'opacity-20 group-hover:opacity-60'
        }`}>
          <span className="w-1 h-1 rounded-full bg-t-accent" />
          <span className="w-1 h-1 rounded-full bg-t-accent" />
          <span className="w-1 h-1 rounded-full bg-t-accent" />
        </div>
      </div>
    );
  }

  return (
    <div
      className={`w-2 cursor-col-resize flex items-center justify-center group relative z-10 ${
        isDragging ? 'bg-t-accent/20' : 'hover:bg-t-accent/10'
      }`}
      onMouseDown={handleMouseDown}
    >
      <div className={`flex flex-col items-center gap-0.5 transition-opacity ${
        isDragging ? 'opacity-100' : 'opacity-20 group-hover:opacity-60'
      }`}>
        <span className="w-1 h-1 rounded-full bg-t-accent" />
        <span className="w-1 h-1 rounded-full bg-t-accent" />
        <span className="w-1 h-1 rounded-full bg-t-accent" />
      </div>
    </div>
  );
};
