import React from 'react';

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

declare const CrystalizedBall: React.FC<CrystalizedBallProps>;
export default CrystalizedBall;

