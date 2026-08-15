import { FC } from 'react';
import { Shield, ExternalLink } from 'lucide-react';
import { cn } from '../../lib/cn';

interface FooterProps {
  className?: string;
}

export const Footer: FC<FooterProps> = ({ className }) => {
  return (
    <footer
      className={cn(
        'border-t border-nexus-border bg-nexus-bg-primary',
        'py-4 px-4',
        className
      )}
    >
      <div className="max-w-[1800px] mx-auto flex flex-col md:flex-row items-center justify-between gap-4">
        {/* Left: Privacy indicator */}
        <div className="flex items-center gap-2 text-sm text-nexus-text-tertiary">
          <Shield className="h-4 w-4 text-nexus-privacy" />
          <span>Privacy Protected by FHE</span>
        </div>

        {/* Center: Links */}
        <div className="flex items-center gap-6 text-sm">
          <FooterLink href="https://docs.vantacube.exchange">Docs</FooterLink>
          <FooterLink href="https://github.com/vantacube">GitHub</FooterLink>
          <FooterLink href="https://twitter.com/vantacube_">Twitter</FooterLink>
        </div>

        {/* Right: Version */}
        <div className="text-xs text-nexus-text-muted">
          VANTACUBE v0.7.0
        </div>
      </div>
    </footer>
  );
};

const FooterLink: FC<{ href: string; children: React.ReactNode }> = ({
  href,
  children,
}) => (
  <a
    href={href}
    target="_blank"
    rel="noopener noreferrer"
    className="text-nexus-text-tertiary hover:text-nexus-text-primary transition-colors flex items-center gap-1"
  >
    {children}
    <ExternalLink className="h-3 w-3" />
  </a>
);
