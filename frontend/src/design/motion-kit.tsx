import React, { useEffect, useState, useRef } from 'react';

import { MOTION_TOKENS } from './motion';



/**

 * Hook to detect user's prefers-reduced-motion OS setting

 */

export function usePrefersReducedMotion(): boolean {

  const [prefersReduced, setPrefersReduced] = useState<boolean>(() => {

    if (typeof window === 'undefined') return false;

    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  });



  useEffect(() => {

    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');

    const handler = (event: MediaQueryListEvent) => setPrefersReduced(event.matches);

    mediaQuery.addEventListener('change', handler);

    return () => mediaQuery.removeEventListener('change', handler);

  }, []);



  return prefersReduced;

}



/**

 * Hook to track tab visibility

 */

export function useTabVisibility(): boolean {

  const [isVisible, setIsVisible] = useState<boolean>(() => {

    if (typeof document === 'undefined') return true;

    return !document.hidden;

  });



  useEffect(() => {

    const handler = () => setIsVisible(!document.hidden);

    document.addEventListener('visibilitychange', handler);

    return () => document.removeEventListener('visibilitychange', handler);

  }, []);



  return isVisible;

}



/**

 * Reveal: Smooth entry with opacity and translateY

 */

export interface RevealProps {

  children: React.ReactNode;

  delayMs?: number;

  durationMs?: number;

  yOffset?: number;

  className?: string;

}



export function Reveal({

  children,

  delayMs = 0,

  durationMs = MOTION_TOKENS.durations.normal,

  yOffset = 20,

  className = '',

}: RevealProps) {

  const prefersReduced = usePrefersReducedMotion();

  const [mounted, setMounted] = useState(false);



  useEffect(() => {

    const timer = setTimeout(() => setMounted(true), delayMs);

    return () => clearTimeout(timer);

  }, [delayMs]);



  if (prefersReduced) {

    return <div className={className}>{children}</div>;

  }



  return (

    <div

      className={className}

      style={{

        opacity: mounted ? 1 : 0,

        transform: mounted ? 'translateY(0px)' : `translateY(${yOffset}px)`,

        transition: `opacity ${durationMs}ms ${MOTION_TOKENS.easings.standard}, transform ${durationMs}ms ${MOTION_TOKENS.easings.standard}`,

        willChange: 'opacity, transform',

      }}

    >

      {children}

    </div>

  );

}



/**

 * Stagger: Container applying staggered reveal to its child items

 */

export interface StaggerProps {

  children: React.ReactNode[];

  staggerMs?: number;

  baseDelayMs?: number;

  className?: string;

}



export function Stagger({

  children,

  staggerMs = 60,

  baseDelayMs = 0,

  className = '',

}: StaggerProps) {

  const prefersReduced = usePrefersReducedMotion();



  if (prefersReduced) {

    return <div className={className}>{children}</div>;

  }



  return (

    <div className={className}>

      {React.Children.map(children, (child, index) => (

        <Reveal key={index} delayMs={baseDelayMs + index * staggerMs}>

          {child}

        </Reveal>

      ))}

    </div>

  );

}



/**

 * CountUp: Numeric countup animation using requestAnimationFrame

 */

export interface CountUpProps {

  value: number;

  durationMs?: number;

  formatter?: (val: number) => string;

  className?: string;

}



export function CountUp({

  value,

  durationMs = MOTION_TOKENS.durations.normal,

  formatter = (v) => Math.round(v).toLocaleString(),

  className = '',

}: CountUpProps) {

  const prefersReduced = usePrefersReducedMotion();

  const isVisible = useTabVisibility();

  const [displayValue, setDisplayValue] = useState<number>(() => (prefersReduced || !isVisible ? value : 0));

  const prevValueRef = useRef<number>(displayValue);



  useEffect(() => {

    if (prefersReduced || !isVisible || durationMs <= 0) {

      setDisplayValue(value);

      prevValueRef.current = value;

      return;

    }



    const startVal = prevValueRef.current;

    const endVal = value;

    const startTime = performance.now();



    let animFrame: number;

    const step = (currentTime: number) => {

      const elapsed = currentTime - startTime;

      const progress = Math.min(elapsed / durationMs, 1);

      // Ease out deceleration

      const eased = 1 - Math.pow(1 - progress, 3);

      const current = startVal + (endVal - startVal) * eased;

      setDisplayValue(current);



      if (progress < 1) {

        animFrame = requestAnimationFrame(step);

      } else {

        prevValueRef.current = endVal;

      }

    };



    animFrame = requestAnimationFrame(step);

    return () => cancelAnimationFrame(animFrame);

  }, [value, durationMs, prefersReduced, isVisible]);



  return <span className={className}>{formatter(displayValue)}</span>;

}



/**

 * DriftBackground: Gentle drifting ambient network grid/gradient

 */

export interface DriftBackgroundProps {

  className?: string;

}



export function DriftBackground({ className = '' }: DriftBackgroundProps) {

  const prefersReduced = usePrefersReducedMotion();

  const isVisible = useTabVisibility();



  if (prefersReduced) {

    return (

      <div

        className={`pointer-events-none fixed inset-0 z-0 ${className}`}

        style={{

          background: 'radial-gradient(ellipse at 50% 20%, rgba(56, 189, 248, 0.08) 0%, transparent 70%)',

        }}

      />

    );

  }



  return (

    <div

      className={`pointer-events-none fixed inset-0 z-0 overflow-hidden ${className}`}

      aria-hidden="true"

    >

      {/* Ambient Radial Gradient Base */}

      <div

        style={{

          position: 'absolute',

          inset: 0,

          width: '100%',

          height: '100%',

          background: 'radial-gradient(circle at 50% 30%, rgba(56, 189, 248, 0.05) 0%, rgba(129, 140, 248, 0.02) 35%, transparent 70%)',

        }}

      />

      {/* Drifting ICS/OT Coordinate Grid Mesh */}

      <div

        className="drift-mesh-grid"

        style={{

          position: 'absolute',

          inset: '-24px',

          width: 'calc(100% + 48px)',

          height: 'calc(100% + 48px)',

          backgroundImage: `

            linear-gradient(to right, rgba(56, 189, 248, 0.22) 1px, transparent 1px),

            linear-gradient(to bottom, rgba(56, 189, 248, 0.22) 1px, transparent 1px)

          `,

          backgroundSize: '128px 128px',

          maskImage: 'radial-gradient(ellipse at 50% 35%, black 20%, transparent 60%)',

          WebkitMaskImage: 'radial-gradient(ellipse at 50% 35%, black 20%, transparent 60%)',

          animation: isVisible ? 'driftGrid 42s ease-in-out infinite alternate' : 'none',

          willChange: 'transform',

        }}

      />

      <style>{`

        @keyframes driftGrid {

          0% { transform: translate3d(0px, 0px, 0); }

          50% { transform: translate3d(8px, -5px, 0); }

          100% { transform: translate3d(-5px, 6px, 0); }

        }

      `}</style>

    </div>

  );

}

