import React from 'react';

export interface GradientWavesProps {
  horizonColor?: string;
  waveColor?: string;
  crestColor?: string;
  backgroundColor?: string;
  lightMode?: boolean;
  speed?: number;
  amplitude?: number;
  waveScale?: number;
  waveRatio?: number;
  swell?: number;
  turbulence?: number;
  tilt?: number;
  zoom?: number;
  height?: number;
  fogDepth?: number;
  relief?: number;
  lightAngle?: number;
  sheen?: number;
  brightness?: number;
  opacity?: number;
  grain?: number;
  quality?: 'low' | 'medium' | 'high';
  intro?: boolean;
  mouseInteraction?: boolean;
  swellOnClick?: boolean;
  parallaxStrength?: number;
  className?: string;
  style?: React.CSSProperties;
}

export interface CrystalizedBallProps {
  preset?: 'plasma' | 'aurora' | 'nebula' | 'ember' | 'frost' | 'solar' | 'eclipse' | 'abyss';
  color?: string;
  size?: number;
  crackle?: number;
  flares?: number;
  glow?: number;
  sparks?: number;
  particleCount?: number;
  fill?: number;
  motion?: 'rise' | 'fall' | 'drift' | 'orbit';
  particleShape?: 'square' | 'round';
  depth?: number;
  sway?: number;
  twinkle?: number;
  haze?: number;
  dustSpeed?: number;
  interactive?: boolean;
  hoverStrength?: number;
  light?: boolean;
  className?: string;
  style?: React.CSSProperties;
}

declare module '*/GradientWaves' {
  const GradientWaves: React.FC<GradientWavesProps>;
  export default GradientWaves;
}

declare module '*/CrystalizedBall' {
  const CrystalizedBall: React.FC<CrystalizedBallProps>;
  export default CrystalizedBall;
}
