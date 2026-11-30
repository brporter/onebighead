import type { Item } from '../../utils/types';

export type InventoryItem = Item & { id: number };
export type InventoryVisibility = 'all' | 'public' | 'private';
export type InventoryOrder = 'ascending' | 'descending';

export function filterInventory(items: InventoryItem[], { search, visibility, order }: {
  search: string;
  visibility: InventoryVisibility;
  order: InventoryOrder;
}): InventoryItem[] {
  const term = search.trim().toLowerCase();
  return items.filter(item => `${item.name} ${item.summary}`.toLowerCase().includes(term) &&
    (visibility === 'all' || item.effectiveIsPublic === (visibility === 'public')))
    .sort((left, right) => (left.name.localeCompare(right.name) || left.id - right.id) * (order === 'ascending' ? 1 : -1));
}
