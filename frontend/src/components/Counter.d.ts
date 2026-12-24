import React from 'react';

export interface CounterProps {
  value: number;
  fontSize?: number;
  padding?: number;
  gap?: number;
  textColor?: string;
  gradient?: string;
  fontWeight?: React.CSSProperties['fontWeight'];
  direction?: 'auto' | 'up' | 'down' | 'shortest';
  duration?: number;
  delay?: number;
  ease?: string;
  prefix?: string;
  suffix?: string;
  decimals?: number;
  className?: string;
  style?: React.CSSProperties;
}

declare const Counter: React.FC<CounterProps>;
export default Counter;
