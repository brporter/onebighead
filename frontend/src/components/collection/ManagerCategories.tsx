import { closestCenter, DndContext, KeyboardSensor, PointerSensor, useSensor, useSensors, type DragEndEvent } from '@dnd-kit/core';
import { SortableContext, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { useMemo, useState } from 'react';
import { CategoryHierarchy, type CategoryRow } from '../../data/categories/CategoryHierarchy';
import { computeReorderUpdates } from '../../data/categories/categoryOrder';
import type { Category } from '../../utils/types';
import { DragHandle } from '../common/DragHandle';

interface Props {
  categories: Category[];
  selected: number | null;
  phone: boolean;
  busy: boolean;
  onSelect: (id: number | null) => void;
  onEdit: (category: Category | null) => void;
  onReorder: (updates: { categoryId: number; sortOrder: number }[]) => void;
}

function ManagerCategory({ row, selected, phone, busy, onSelect, onEdit, expanded, onExpand }: Pick<Props, 'selected' | 'phone' | 'busy' | 'onSelect' | 'onEdit'> & {
  row: CategoryRow;
  expanded: boolean;
  onExpand: () => void;
}) {
  const { category, depth } = row;
  const editable = !phone && !category.isSystem;
  const disabled = busy || !editable;
  const { setNodeRef, attributes, listeners, transform, transition } = useSortable({
    id: category.categoryId, disabled: { draggable: disabled, droppable: disabled },
  });
  return <li ref={setNodeRef} className="collection-manager__category-row"
    style={{ paddingInlineStart: `${Math.min(depth, 4) * 12}px`, transform: CSS.Transform.toString(transform), transition }}>
    {editable && <DragHandle label={`Move ${category.name}`} attributes={attributes} listeners={listeners} />}
    {!phone && row.hasChildren && <button type="button" className="btn btn--ghost collection-manager__icon" aria-expanded={expanded}
      aria-label={`${expanded ? 'Collapse' : 'Expand'} ${category.name}`} onClick={onExpand}>{expanded ? '▾' : '▸'}</button>}
    <button type="button" className="collection-manager__category-name" aria-current={selected === category.categoryId}
      onClick={() => onSelect(category.categoryId)}>{category.name}</button>
    {editable && <button type="button" className="btn btn--ghost collection-manager__icon" aria-label={`Edit ${category.name}`} disabled={busy}
      onClick={() => onEdit(category)}>✎</button>}
  </li>;
}

export function ManagerCategories({ categories, selected, phone, busy, onSelect, onEdit, onReorder }: Props) {
  const hierarchy = useMemo(() => new CategoryHierarchy(categories), [categories]);
  const [collapsed, setCollapsed] = useState<number[]>([]);
  const sortableRows = hierarchy.rows.filter(({ category }) => !category.isSystem && (phone ||
    !hierarchy.pathTo(category.categoryId).slice(0, -1).some(parent => collapsed.includes(parent.categoryId))));
  const pinnedRows = hierarchy.rows.filter(({ category }) => category.isSystem)
    .map(row => ({ ...row, depth: 0, hasChildren: false }));
  const rows = [...sortableRows, ...pinnedRows];
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 8 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }));

  function finish({ active, over }: DragEndEvent) {
    if (!over) return;
    const oldIndex = sortableRows.findIndex(row => row.category.categoryId === active.id);
    const newIndex = sortableRows.findIndex(row => row.category.categoryId === over.id);
    if (oldIndex < 0 || newIndex < 0) return;
    const updates = computeReorderUpdates(categories, Number(active.id), Number(over.id), oldIndex < newIndex);
    if (updates) onReorder(updates);
  }

  return <>
    <div className="collection-manager__pane-heading"><h2>Categories</h2></div>
    {!phone && <button type="button" className="btn btn--primary collection-manager__category-add" disabled={busy}
      onClick={() => onEdit(null)}>+ Category</button>}
    <button type="button" className="collection-manager__category-name" aria-current={selected === null} onClick={() => onSelect(null)}>All items</button>
    <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={finish}>
      <SortableContext items={sortableRows.map(row => row.category.categoryId)} strategy={verticalListSortingStrategy}>
        <ul className="collection-manager__categories" aria-label="Collection categories">
          {rows.map(row => <ManagerCategory key={row.category.categoryId} row={row}
            expanded={!collapsed.includes(row.category.categoryId)}
            onExpand={() => setCollapsed(ids => ids.includes(row.category.categoryId)
              ? ids.filter(id => id !== row.category.categoryId) : [...ids, row.category.categoryId])}
            {...{ selected, phone, busy, onSelect, onEdit }} />)}
        </ul>
      </SortableContext>
    </DndContext>
  </>;
}
