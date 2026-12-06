import { useCallback, useRef, useState, type ReactNode } from 'react';
import { ModalDialog } from '../components/common/ModalDialog';
import { ConfirmationContext, type ConfirmationOptions } from './useConfirmation';

const discard: ConfirmationOptions = { title: 'Discard Changes', action: 'Discard', danger: true };

export function ConfirmationProvider({ children }: { children: ReactNode }) {
  const [dialog, setDialog] = useState<(ConfirmationOptions & {
    message: string;
    finish: (accepted: boolean) => void;
  }) | null>(null);
  const active = useRef<((accepted: boolean) => void) | null>(null);

  const request = useCallback((message: string, options: ConfirmationOptions | undefined, signal: AbortSignal) => {
    if (active.current || signal.aborted) return Promise.resolve(false);

    return new Promise<boolean>(resolve => {
      const abort = () => finish(false);
      const finish = (accepted: boolean) => {
        if (active.current !== finish) return;
        signal.removeEventListener('abort', abort);
        active.current = null;
        setDialog(null);
        resolve(accepted);
      };

      active.current = finish;
      signal.addEventListener('abort', abort, { once: true });
      setDialog({ ...(options ?? discard), message, finish });
    });
  }, []);

  return <ConfirmationContext.Provider value={request}>
    {children}
    {dialog && <ModalDialog label={dialog.title} onClose={() => dialog.finish(false)}>
      <div className="modal">
        <div className="modal__header"><h2 className="modal__title">{dialog.title}</h2></div>
        <div className="modal__body"><p>{dialog.message}</p></div>
        <div className="modal__footer">
          <button type="button" className="modal__button modal__button--secondary" autoFocus
            onClick={() => dialog.finish(false)}>Cancel</button>
          <button type="button" className={`modal__button modal__button--${dialog.danger ? 'danger' : 'primary'}`}
            onClick={() => dialog.finish(true)}>{dialog.action}</button>
        </div>
      </div>
    </ModalDialog>}
  </ConfirmationContext.Provider>;
}
