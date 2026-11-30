import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { useState, type ComponentProps } from 'react';
import type { ItemMoveResult } from '../src/data/items/useItems';
import { ManagerInventory } from '../src/components/collection/ManagerInventory';
import { filterInventory, type InventoryItem } from '../src/data/items/inventoryFilters';
import { UserFlag } from '../src/utils/types';
import { createMockCategory, createMockItem } from './testUtils/factories';
import { deferred } from './testUtils/deferred';

const publication = vi.hoisted(() => ({ requestPublish: vi.fn(), requestUnpublish: vi.fn() }));
vi.mock('../src/contexts/usePublish', () => ({ usePublish: () => publication }));

const books = createMockCategory({ categoryId: 2, name: 'Books' });
const unassigned = createMockCategory({ categoryId: 3, name: 'Unassigned Items', isSystem: true });
const item = (id: number, overrides: Partial<InventoryItem> = {}): InventoryItem =>
  ({ ...createMockItem({ id, categoryId: 2, name: `Item ${id}` }), id, ...overrides });
const items = [item(1, { userFlag: UserFlag.TradeOrSell }), item(2, { categoryId: null, effectiveIsPublic: true })];
const button = (name: string) => screen.getByRole('button', { name });

function show(overrides: Partial<ComponentProps<typeof ManagerInventory>> = {}) {
  const props = {
    items, total: items.length, title: 'Inventory', categories: [books, unassigned], phone: false,
    search: '', visibility: 'all' as const, order: 'ascending' as const,
    onSearch: vi.fn(), onVisibility: vi.fn(), onOrder: vi.fn(), onSelect: vi.fn(), onAdd: vi.fn(),
    onMove: vi.fn().mockResolvedValue({ failed: [], error: null }),
    ...overrides,
  };
  function TestInventory() {
    const [moving, setMoving] = useState(false);
    return <ManagerInventory {...props} moving={moving} onMove={async (ids, categoryId) => {
      setMoving(true);
      try { return await props.onMove(ids, categoryId); }
      finally { setMoving(false); }
    }} />;
  }
  render(<TestInventory />);
  return props;
}

beforeEach(() => vi.clearAllMocks());

it('searches summaries, filters effective visibility, and gives equal names stable order', () => {
  const matches = [item(4, { name: 'Guide', summary: 'Lakes' }), item(2, { name: 'Guide', summary: 'lakes' }),
    item(3, { name: 'Guide', summary: 'Lakes', effectiveIsPublic: true })];
  expect(filterInventory(matches, { search: ' LAKES ', visibility: 'private', order: 'ascending' }).map(entry => entry.id)).toEqual([2, 4]);
  expect(filterInventory(matches, { search: 'lakes', visibility: 'public', order: 'descending' }).map(entry => entry.id)).toEqual([3]);
  expect(filterInventory(matches, { search: '', visibility: 'all', order: 'descending' }).map(entry => entry.id)).toEqual([4, 3, 2]);
});

it('supports page selection, each publication action, and individual selection', async () => {
  const user = userEvent.setup();
  const props = show();
  expect(screen.getByRole('cell', { name: 'Trade or sell' })).toBeVisible();
  expect(screen.getByRole('cell', { name: 'No category' })).toBeVisible();
  await user.click(button('Item 1'));
  await user.click(button('+ Item'));
  expect(props.onSelect).toHaveBeenCalledWith(1);
  expect(props.onAdd).toHaveBeenCalledOnce();
  const selectAll = screen.getByRole('checkbox', { name: 'Select all items on this page' });
  await user.click(selectAll);
  await user.click(button('Publish'));
  await user.click(button('Unpublish'));
  const selected = [{ type: 'item', id: 1 }, { type: 'item', id: 2 }];
  expect(publication.requestPublish).toHaveBeenCalledWith(selected);
  expect(publication.requestUnpublish).toHaveBeenCalledWith(selected);
  await user.click(selectAll);
  expect(screen.queryByText('2 selected')).not.toBeInTheDocument();
  await user.click(screen.getByRole('checkbox', { name: 'Select Item 1' }));
  await user.click(screen.getByRole('checkbox', { name: 'Select Item 1' }));
  await user.click(screen.getByRole('checkbox', { name: 'Select Item 2' }));
  await user.click(button('Clear'));
  expect(screen.queryByText('1 selected')).not.toBeInTheDocument();
});

it('retains failed move selections and never retries items already moved successfully', async () => {
  const user = userEvent.setup();
  const pending = deferred<ItemMoveResult>();
  const onMove = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce({ failed: [], error: null });
  show({ onMove });
  await user.click(screen.getByRole('checkbox', { name: 'Select all items on this page' }));
  await user.click(button('Move selected'));
  const dialog = screen.getByRole('dialog', { name: 'Move selected items' });
  await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Destination category' }), '2');
  await user.click(button('Move items'));
  expect(button('Moving…')).toBeDisabled();
  fireEvent(dialog, new Event('cancel', { bubbles: true, cancelable: true }));
  expect(dialog).toBeVisible();
  pending.resolve({ failed: [2], error: 'Try again' });
  expect(await screen.findByRole('alert')).toHaveTextContent('Try again');
  await user.click(button('Move items'));
  await waitFor(() => expect(dialog).not.toBeInTheDocument());
  expect(onMove.mock.calls).toEqual([[[1, 2], 2], [[2], 2]]);
});

it('distinguishes the real Unassigned Items destination from clearing the category', async () => {
  const user = userEvent.setup();
  const { onMove } = show();
  const selectFirst = async () => {
    await user.click(screen.getByRole('checkbox', { name: 'Select Item 1' }));
    await user.click(button('Move selected'));
    return screen.getByRole('combobox', { name: 'Destination category' });
  };
  const select = await selectFirst();
  expect(within(select).getByRole('option', { name: 'No category' })).toHaveValue('');
  expect(within(select).getByRole('option', { name: 'Unassigned Items' })).toHaveValue('3');
  await user.selectOptions(select, '3');
  await user.click(button('Move items'));
  await user.selectOptions(await selectFirst(), '');
  await user.click(button('Move items'));
  expect(onMove).toHaveBeenCalledTimes(2);
  expect(onMove).toHaveBeenNthCalledWith(1, [1], 3);
  expect(onMove).toHaveBeenNthCalledWith(2, [1], null);
});

it('dismisses the move dialog by cancel or escape without mutating any items', async () => {
  const user = userEvent.setup();
  const props = show();
  await user.click(screen.getByRole('checkbox', { name: 'Select Item 1' }));
  await user.click(button('Move selected'));
  await user.click(button('Cancel'));
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  await user.click(button('Move selected'));
  fireEvent(screen.getByRole('dialog'), new Event('cancel', { bubbles: true, cancelable: true }));
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  expect(props.onMove).not.toHaveBeenCalled();
});

it('paginates without losing selections on other pages and resets for new search or visibility', async () => {
  const user = userEvent.setup();
  const props = show({ items: Array.from({ length: 26 }, (_, index) => item(index + 1)) });
  expect(button('Previous')).toBeDisabled();
  await user.click(screen.getByRole('checkbox', { name: 'Select all items on this page' }));
  await user.click(button('Next'));
  expect(button('Next')).toBeDisabled();
  expect(button('Item 26')).toBeVisible();
  await user.click(screen.getByRole('checkbox', { name: 'Select all items on this page' }));
  expect(screen.getByText('26 selected')).toBeVisible();
  await user.click(button('Previous'));
  await user.selectOptions(screen.getByRole('combobox', { name: 'Visibility' }), 'private');
  expect(props.onVisibility).toHaveBeenCalledWith('private');
  expect(screen.queryByText('26 selected')).not.toBeInTheDocument();
  await user.type(screen.getByRole('searchbox'), 'x');
  expect(props.onSearch).toHaveBeenCalledWith('x');
  await user.selectOptions(screen.getByRole('combobox', { name: 'Sort items' }), 'descending');
  expect(props.onOrder).toHaveBeenCalledWith('descending');
});

it('shows a phone list and an empty inventory state', async () => {
  const user = userEvent.setup();
  const props = show({ phone: true });
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /Item 1/ }));
  expect(props.onSelect).toHaveBeenCalledWith(1);
  const empty = render(<ManagerInventory {...props} moving={false} items={[]} />);
  expect(within(empty.container).getByText('No items found')).toBeVisible();
});
