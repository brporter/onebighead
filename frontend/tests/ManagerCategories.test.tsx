import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { DragEndEvent } from '@dnd-kit/core';
import type { ReactNode } from 'react';
import { expect, it, vi } from 'vitest';
import { ManagerCategories } from '../src/components/collection/ManagerCategories';
import { managerDevice } from '../src/data/routes/managerViewport';
import { createMockCategory } from './testUtils/factories';

const drag = vi.hoisted(() => ({ end: vi.fn<(event: DragEndEvent) => void>() }));
vi.mock('@dnd-kit/core', async importOriginal => ({
  ...await importOriginal<typeof import('@dnd-kit/core')>(),
  DndContext: ({ onDragEnd, children }: { onDragEnd: typeof drag.end; children: ReactNode }) => {
    drag.end = onDragEnd;
    return children;
  },
}));

const root = createMockCategory({ name: 'Root' });
const sibling = createMockCategory({ categoryId: 2, name: 'Sibling', sortOrder: 1 });
const child = createMockCategory({ categoryId: 3, name: 'Child', parentCategoryId: 1 });
const system = createMockCategory({ categoryId: 4, name: 'Unassigned Items', isSystem: true, sortOrder: -100 });
const button = (name: string) => screen.getByRole('button', { name });

it('browses and edits categories and reorders only siblings by dragging', async () => {
  const user = userEvent.setup();
  const onSelect = vi.fn(), onEdit = vi.fn(), onReorder = vi.fn();
  render(<ManagerCategories categories={[root, sibling, child, system]} selected={2}
    phone={false} busy={false} {...{ onSelect, onEdit, onReorder }} />);
  expect(button('Sibling')).toHaveAttribute('aria-current', 'true');
  expect(button('Move Root')).toBeVisible();
  expect(screen.queryByRole('button', { name: 'Edit Unassigned Items' })).not.toBeInTheDocument();
  await user.click(button('Collapse Root'));
  expect(screen.queryByRole('button', { name: 'Child' })).not.toBeInTheDocument();
  await user.click(button('Expand Root'));
  await user.click(button('+ Category'));
  await user.click(button('Edit Sibling'));
  await user.click(button('Child'));
  await user.click(button('All items'));
  expect(onEdit.mock.calls).toEqual([[null], [sibling]]);
  expect(onSelect.mock.calls).toEqual([[3], [null]]);

  act(() => drag.end({ active: { id: 1 }, over: null } as DragEndEvent));
  act(() => drag.end({ active: { id: 1 }, over: { id: 3 } } as DragEndEvent));
  act(() => drag.end({ active: { id: 4 }, over: { id: 1 } } as DragEndEvent));
  act(() => drag.end({ active: { id: 1 }, over: { id: 4 } } as DragEndEvent));
  expect(onReorder).not.toHaveBeenCalled();
  act(() => drag.end({ active: { id: 1 }, over: { id: 2 } } as DragEndEvent));
  act(() => drag.end({ active: { id: 2 }, over: { id: 1 } } as DragEndEvent));
  expect(onReorder).toHaveBeenCalledTimes(2);
  expect(onReorder).toHaveBeenLastCalledWith([{ categoryId: 2, sortOrder: 0 }, { categoryId: 1, sortOrder: 1 }]);
});

it.each([false, true])('pins Unassigned Items after all ordinary categories on phone: %s', async phone => {
  const user = userEvent.setup();
  const onSelect = vi.fn();
  const props = { selected: null, phone, busy: false, onSelect, onEdit: vi.fn(), onReorder: vi.fn() };
  const view = render(<ManagerCategories {...props} categories={[system, sibling, child, root]} />);
  const list = screen.getByRole('list', { name: 'Collection categories' });
  const names = () => within(list).getAllByRole('listitem').map(row => row.querySelector('.collection-manager__category-name')?.textContent);
  expect(names()).toEqual(['Root', 'Child', 'Sibling', 'Unassigned Items']);
  expect(within(list).queryByRole('button', { name: 'Move Unassigned Items' })).not.toBeInTheDocument();
  await user.click(button('Unassigned Items'));
  expect(onSelect).toHaveBeenCalledWith(system.categoryId);
  view.rerender(<ManagerCategories {...props} categories={[system, { ...sibling, sortOrder: -1 }, child, root]} />);
  expect(names()).toEqual(['Sibling', 'Root', 'Child', 'Unassigned Items']);
});

it.each([
  ['Mozilla iPhone', 1, 'phone'],
  ['Mozilla Android 16 Mobile', 1, 'phone'],
  ['Mozilla iPad', 1, 'tablet'],
  ['Mozilla Macintosh', 5, 'tablet'],
  ['Mozilla Macintosh', 0, 'desktop'],
  ['Mozilla Windows', 5, 'desktop'],
] as const)('recognizes %s with %s touch points as %s', (agent, touchPoints, expected) => {
  expect(managerDevice(agent, touchPoints)).toBe(expected);
});
