import React from 'react';
import Icon from './Icon.jsx';

export default function ThemeButton({ theme, onToggle }) {
  const light = theme === 'light';
  return <button type="button" className="quiet" onClick={onToggle}><Icon name={light ? 'moon' : 'sun'} />{light ? 'Dark mode' : 'Light mode'}</button>;
}
