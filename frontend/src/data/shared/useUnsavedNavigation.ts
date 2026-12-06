import { useCallback, useEffect, useRef } from 'react';
import { useBlocker } from 'react-router-dom';
import { useSessionProtection } from '../auth/useSessionChanges';
import { useConfirmation } from '../../contexts/useConfirmation';

/** Protects drafts during SPA history changes and full-page navigations. */
export function useUnsavedNavigation(dirty: boolean, pending: boolean) {
  const session = useSessionProtection(dirty, pending);
  const ask = useConfirmation();
  const completing = useRef(false);
  const blocker = useBlocker(({ currentLocation, nextLocation }) =>
    !completing.current && (dirty || pending) && (currentLocation.pathname !== nextLocation.pathname || currentLocation.search !== nextLocation.search));

  // A successful mutation or confirmed discard may navigate before React commits
  // the cleared editor state. Limit that permission to this synchronous callback.
  const completeNavigation = useCallback((navigate: () => void) => {
    completing.current = true;
    try { navigate(); } finally { completing.current = false; }
  }, []);

  useEffect(() => {
    if (blocker.state !== 'blocked') return;
    if (pending) {
      blocker.reset();
      return;
    }

    const controller = new AbortController();
    void ask('You have unsaved changes. Discard them?', undefined, controller.signal).then(accepted => {
      if (controller.signal.aborted) return;
      if (accepted) blocker.proceed();
      else blocker.reset();
    });
    return () => controller.abort();
  }, [ask, blocker, pending]);

  useEffect(() => {
    if (!dirty && !pending) return;
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (session?.getSnapshot().leaving) return;
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', beforeUnload);
    return () => window.removeEventListener('beforeunload', beforeUnload);
  }, [dirty, pending, session]);

  return completeNavigation;
}
