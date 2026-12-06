/**
 * Industrial Cybersecurity Dashboard Motion Constants
 * Enforces restrained, purposeful animations for OT telemetry consoles.
 * Complies with WCAG 2.1 guideline 2.3 (Seizures and Physical Reactions)
 * and prefers-reduced-motion user accessibility preferences.
 */

export interface DurationTokens {
  readonly fast: number;
  readonly normal: number;
  readonly slow: number;
  readonly pulsePeriod: number;
}

export interface EasingTokens {
  readonly standard: string;
  readonly decelerate: string;
  readonly accelerate: string;
}

export interface MotionConfig {
  readonly durations: DurationTokens;
  readonly easings: EasingTokens;
  readonly maxConcurrentLoops: number;
  readonly allowsFlashing: boolean;
  readonly pauseWhenHidden: boolean;
}

/**
 * Standard Production Motion Tokens
 */
export const MOTION_TOKENS: MotionConfig = {
  durations: {
    /** Micro-interactions, hover boundaries, active button presses */
    fast: 150,
    /** Standard drawer slides, tab transitions, metric counter rollups */
    normal: 300,
    /** High-impact view entries, modal drawer overlays */
    slow: 600,
    /** Critical alarm breathing pulse cycle (must be >= 3000ms to prevent visual fatigue) */
    pulsePeriod: 3200,
  },
  easings: {
    /** Custom smooth deceleration curve for interactive components */
    standard: "cubic-bezier(0.22, 1, 0.36, 1)",
    /** Fast entrance deceleration */
    decelerate: "cubic-bezier(0.16, 1, 0.3, 1)",
    /** Sharp exit acceleration */
    accelerate: "cubic-bezier(0.4, 0, 1, 1)",
  },
  /** Strictly enforce maximum 2 looping animations on screen simultaneously */
  maxConcurrentLoops: 2,
  /** Strobe, flashing, and screen shakes are strictly prohibited */
  allowsFlashing: false,
  /** Background tabs pause animation rendering */
  pauseWhenHidden: true,
} as const;

/**
 * Prefers-Reduced-Motion Variant Overrides
 * Used when window.matchMedia('(prefers-reduced-motion: reduce)') is true.
 */
export const REDUCED_MOTION_TOKENS: MotionConfig = {
  durations: {
    fast: 0,
    normal: 0,
    slow: 0,
    pulsePeriod: 0,
  },
  easings: {
    standard: "linear",
    decelerate: "linear",
    accelerate: "linear",
  },
  maxConcurrentLoops: 0,
  allowsFlashing: false,
  pauseWhenHidden: true,
} as const;

/**
 * Helper to determine active motion configuration based on environment
 */
export function getMotionConfig(prefersReducedMotion = false): MotionConfig {
  return prefersReducedMotion ? REDUCED_MOTION_TOKENS : MOTION_TOKENS;
}
