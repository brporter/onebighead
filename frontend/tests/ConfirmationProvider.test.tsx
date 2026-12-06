import { act, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect, useState } from 'react';
import { createMemoryRouter, Link, RouterProvider } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { ConfirmationProvider } from '../src/contexts/ConfirmationProvider';
import { useConfirmation } from '../src/contexts/useConfirmation';
import { SupportModal } from '../src/components/support/SupportModal';
import { SessionChanges } from '../src/data/auth/SessionChanges';
import { useUnsavedNavigation } from '../src/data/shared/useUnsavedNavigation';
import { deferred } from './testUtils/deferred';

vi.unmock('../src/contexts/useConfirmation');

it('waits for an explicit decision, rejects overlapping requests, and supports Escape', async () => {
  const user = userEvent.setup();
  const result = vi.fn();
  function Actions() {
    const ask = useConfirmation();
    return <button type="button" onClick={() => {
      void ask('Cancel the invitation for Pat?', { title: 'Cancel Invitation', action: 'Cancel Invitation', danger: true }).then(result);
      void ask('Another request').then(result);
    }}>Manage invitation</button>;
  }

  render(<ConfirmationProvider><Actions /></ConfirmationProvider>);
  await user.click(screen.getByRole('button', { name: 'Manage invitation' }));
  let dialog = screen.getByRole('dialog', { name: 'Cancel Invitation' });
  expect(dialog).toHaveAttribute('open');
  expect(dialog).toHaveTextContent('Cancel the invitation for Pat?');
  expect(result.mock.calls).toEqual([[false]]);
  await user.click(within(dialog).getByRole('button', { name: 'Cancel Invitation' }));
  expect(result.mock.calls).toEqual([[false], [true]]);
  expect(dialog).not.toBeInTheDocument();

  await user.click(screen.getByRole('button', { name: 'Manage invitation' }));
  dialog = screen.getByRole('dialog', { name: 'Cancel Invitation' });
  await act(async () => {
    fireEvent(dialog, new Event('cancel', { bubbles: true, cancelable: true }));
    fireEvent(dialog, new Event('cancel', { bubbles: true, cancelable: true }));
  });
  expect(result.mock.calls).toEqual([[false], [true], [false], [false]]);
  expect(dialog).not.toBeInTheDocument();
});

it('clears a dialog when its requester unmounts and rejects subsequent stale calls', async () => {
  let request!: ReturnType<typeof useConfirmation>;
  function Owner() {
    const ask = useConfirmation();
    useEffect(() => { request = ask; }, [ask]);
    return null;
  }

  const view = render(<ConfirmationProvider><Owner /></ConfirmationProvider>);
  let result!: Promise<boolean>;
  act(() => { result = request('Renew the link?', { title: 'Renew Link', action: 'Renew' }); });
  expect(screen.getByRole('button', { name: 'Renew' })).toHaveClass('modal__button--primary');
  view.rerender(<ConfirmationProvider>{null}</ConfirmationProvider>);
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  await expect(result).resolves.toBe(false);
  await expect(request('Stale request')).resolves.toBe(false);
});

it('keeps an underlying modal and its draft when a nested discard is cancelled', async () => {
  const user = userEvent.setup();
  const onClose = vi.fn();
  render(<ConfirmationProvider><SupportModal isOpen userEmail="reader@example.com" onClose={onClose} /></ConfirmationProvider>);
  const composer = screen.getByRole('dialog', { name: 'Contact Support' });
  await user.type(within(composer).getByRole('textbox', { name: 'Subject' }), 'Draft request');
  await user.click(within(composer).getByRole('button', { name: 'Close' }));
  let dialog = screen.getByRole('dialog', { name: 'Discard Changes' });
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  expect(onClose).not.toHaveBeenCalled();
  expect(within(composer).getByRole('textbox', { name: 'Subject' })).toHaveValue('Draft request');
  await user.click(within(composer).getByRole('button', { name: 'Close' }));
  dialog = screen.getByRole('dialog', { name: 'Discard Changes' });
  await user.click(within(dialog).getByRole('button', { name: 'Discard' }));
  expect(onClose).toHaveBeenCalledOnce();
});

it('requires a provider when requesting a confirmation', () => {
  let request!: ReturnType<typeof useConfirmation>;
  function Owner() {
    const ask = useConfirmation();
    useEffect(() => { request = ask; }, [ask]);
    return null;
  }
  render(<Owner />);
  expect(() => request('Unconfigured')).toThrow('ConfirmationProvider is required');
});

it('keeps the current route on Cancel and proceeds only after Discard', async () => {
  const user = userEvent.setup();
  let startSaving!: () => void;
  function Editor() {
    const [pending, setPending] = useState(false);
    useEffect(() => { startSaving = () => setPending(true); }, []);
    useUnsavedNavigation(true, pending);
    return <Link to="/list">Leave editor</Link>;
  }

  const router = createMemoryRouter([
    { path: '/editor', element: <Editor /> },
    { path: '/list', element: <h1>Item list</h1> },
  ], { initialEntries: ['/editor'] });
  render(<ConfirmationProvider><RouterProvider router={router} /></ConfirmationProvider>);
  await user.click(screen.getByRole('link', { name: 'Leave editor' }));
  let dialog = screen.getByRole('dialog', { name: 'Discard Changes' });
  expect(router.state.location.pathname).toBe('/editor');
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  expect(router.state.location.pathname).toBe('/editor');
  await user.click(screen.getByRole('link', { name: 'Leave editor' }));
  dialog = screen.getByRole('dialog', { name: 'Discard Changes' });
  await user.click(within(dialog).getByRole('button', { name: 'Discard' }));
  expect(await screen.findByRole('heading', { name: 'Item list' })).toBeInTheDocument();

  await act(async () => { await router.navigate('/editor'); });
  await user.click(screen.getByRole('link', { name: 'Leave editor' }));
  dialog = screen.getByRole('dialog', { name: 'Discard Changes' });
  await act(async () => { startSaving(); });
  expect(dialog).not.toBeInTheDocument();
  expect(router.state.location.pathname).toBe('/editor');
  router.dispose();
});

it('serializes asynchronous session confirmations before starting a write', async () => {
  const session = new SessionChanges();
  session.protect({ dirty: true, pending: false });
  const decision = deferred<boolean>();
  const change = vi.fn().mockResolvedValue(undefined);
  const refresh = vi.fn().mockResolvedValue(undefined);
  const confirm = vi.fn(() => decision.promise);
  const first = session.run('workspace', change, refresh, confirm);
  await expect(session.run('logout', change, refresh, confirm)).resolves.toBe(false);
  expect(change).not.toHaveBeenCalled();
  expect(confirm).toHaveBeenCalledOnce();
  decision.resolve(true);
  await expect(first).resolves.toBe(true);
  expect(change).toHaveBeenCalledOnce();
});
