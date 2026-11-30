import { useSyncExternalStore } from 'react';

const phoneMedia = '(max-width: 560px)';

export function managerDevice(userAgent: string, touchPoints: number) {
  if (/iPhone|iPod|Android.*Mobile/.test(userAgent)) return 'phone';
  return /iPad/.test(userAgent) || (userAgent.includes('Macintosh') && touchPoints > 1) ? 'tablet' : 'desktop';
}

function subscribe(onChange: () => void) {
  const media = window.matchMedia(phoneMedia);
  media.addEventListener('change', onChange);
  return () => media.removeEventListener('change', onChange);
}

function isNarrow() {
  return window.matchMedia(phoneMedia).matches;
}

export function useManagerViewport() {
  const narrow = useSyncExternalStore(subscribe, isNarrow);
  const device = managerDevice(navigator.userAgent, navigator.maxTouchPoints);
  return narrow ? 'phone' : device;
}
