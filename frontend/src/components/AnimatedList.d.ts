import React from 'react';

export interface AnimatedListItem {
  id?: string | number;
  icon?: React.ReactNode;
  image?: string;
  title: string;
  description?: string;
  meta?: string;
  badge?: string;
  badgeVariant?: string;
  onClick?: () => void;
  [key: string]: any;
}

export interface AnimatedListProps {
  items?: AnimatedListItem[];
  onItemSelect?: (item: AnimatedListItem, index: number) => void;
  showGradients?: boolean;
  enableArrowNavigation?: boolean;
  className?: string;
  itemClassName?: string;
  displayScrollbar?: boolean;
  initialSelectedIndex?: number;
  maxHeight?: string | number;
  width?: string | number;
  theme?: 'dark' | 'light';
  frame?: boolean;
  style?: React.CSSProperties;
  children?: React.ReactNode;
}

declare const AnimatedList: React.FC<AnimatedListProps>;
export default AnimatedList;
