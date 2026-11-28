import React from 'react';
import { cn } from './ui';

interface ChainReleaseLogoProps {
  size?: 'sm' | 'md' | 'lg';
  showWordmark?: boolean;
  showSubtext?: boolean;
  className?: string;
}

const SIZE_MAP = {
  sm: { box: 'h-8 w-8 rounded-lg', svg: 'h-5 w-5', title: 'text-sm', sub: 'text-[10px]' },
  md: { box: 'h-10 w-10 rounded-xl', svg: 'h-6 w-6', title: 'text-base', sub: 'text-[11px]' },
  lg: { box: 'h-12 w-12 rounded-xl', svg: 'h-7 w-7', title: 'text-lg', sub: 'text-xs' },
};

export function ChainReleaseMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="cr-shield-stroke" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6ee7b7" />
          <stop offset="50%" stopColor="#10b981" />
          <stop offset="100%" stopColor="#059669" />
        </linearGradient>
        <linearGradient id="cr-core-fill" x1="12" y1="10" x2="28" y2="30" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#059669" stopOpacity="0.06" />
        </linearGradient>
      </defs>

      {/* Outer cryptographic hexagon shield */}
      <path
        d="M20 3.5L34 11.25V25.5C34 30.8 27.6 34.9 20 37C12.4 34.9 6 30.8 6 25.5V11.25L20 3.5Z"
        fill="url(#cr-core-fill)"
        stroke="url(#cr-shield-stroke)"
        strokeWidth="2"
        strokeLinejoin="round"
      />

      {/* Interlocking upper & lower chain segments */}
      <path
        d="M14.5 16.5C14.5 13.75 16.95 11.75 20 11.75C22.4 11.75 24.45 12.95 25.15 14.8"
        stroke="#a7f3d0"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <path
        d="M25.5 23.25C25.5 26 23.05 28 20 28C17.6 28 15.55 26.8 14.85 24.95"
        stroke="#34d399"
        strokeWidth="2"
        strokeLinecap="round"
      />

      {/* Verified release check-node */}
      <path
        d="M14.75 20.25L18.4 23.75L26 16.25"
        stroke="#ecfdf5"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Top anchor node */}
      <circle cx="20" cy="3.5" r="1.75" fill="#6ee7b7" />
    </svg>
  );
}

export function ChainReleaseLogo({
  size = 'md',
  showWordmark = false,
  showSubtext = false,
  className,
}: ChainReleaseLogoProps) {
  const s = SIZE_MAP[size];

  return (
    <div className={cn('inline-flex items-center gap-2.5', className)}>
      <div
        className={cn(
          'flex shrink-0 items-center justify-center bg-emerald-500/10 ring-1 ring-emerald-500/30 shadow-[0_0_24px_-6px_rgba(16,185,129,0.45)]',
          s.box,
        )}
      >
        <ChainReleaseMark className={s.svg} />
      </div>
      {showWordmark && (
        <div className="leading-tight">
          <span className={cn('block font-semibold tracking-tight text-zinc-50', s.title)}>
            Chain<span className="text-emerald-400">Release</span>
          </span>
          {showSubtext && (
            <span className={cn('block font-medium text-zinc-500', s.sub)}>
              Release Security SaaS
            </span>
          )}
        </div>
      )}
    </div>
  );
}
