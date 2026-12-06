import { createContext, useCallback, useContext, useEffect, useRef } from 'react';

export interface ConfirmationOptions {
  title: string;
  action: string;
  danger?: boolean;
}

type RequestConfirmation = (message: string, options: ConfirmationOptions | undefined, signal: AbortSignal) => Promise<boolean>;

export const ConfirmationContext = createContext<RequestConfirmation | null>(null);

export function useConfirmation() {
  const request = useContext(ConfirmationContext);
  const lifetime = useRef(new AbortController());

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  return useCallback((message: string, options?: ConfirmationOptions, signal = lifetime.current.signal) => {
    if (!request) throw new Error('ConfirmationProvider is required');
    return request(message, options, signal);
  }, [request]);
}
