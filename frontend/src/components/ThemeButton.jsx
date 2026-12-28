import React from 'react';

export default function ThemeButton({ theme, onToggle }) {
  const next = theme === 'dark' ? 'light' : 'dark';
  return <button type="button" className="quiet" onClick={onToggle}>{next === 'light' ? '☀ Light mode' : '☾ Dark mode'}</button>;
}
