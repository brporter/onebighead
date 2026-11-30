import { useState } from 'react';
import { usePublish } from '../../contexts/usePublish';
import { getErrorMessage } from '../../utils/errorUtils';
import type { InventoryItem, InventoryOrder, InventoryVisibility } from '../../data/items/inventoryFilters';
import type { Category, Item } from '../../utils/types';
import { ContentState } from '../common/ContentState';
import { ModalDialog } from '../common/ModalDialog';
import CategorySelector from '../category/CategorySelector';

interface Props {
  items: InventoryItem[];
  total: number;
  title: string;
  categories: Category[];
  phone: boolean;
  search: string;
  onSearch: (value: string) => void;
  visibility: InventoryVisibility;
  onVisibility: (value: InventoryVisibility) => void;
  order: InventoryOrder;
  onOrder: (value: InventoryOrder) => void;
  onSelect: (id: number) => void;
  onAdd: () => void;
  onMove: (id: number, categoryId: number | null) => Promise<Item>;
}

const PAGE_SIZE = 25;

export function ManagerInventory(props: Props) {
  const { items, total, title, categories, phone, onSelect, onAdd } = props;
  const { requestPublish, requestUnpublish } = usePublish();
  const [page, setPage] = useState(0);
  const [checked, setChecked] = useState<number[]>([]);
  const [moveOpen, setMoveOpen] = useState(false);
  const [destination, setDestination] = useState<number | null>(null);
  const [moving, setMoving] = useState(false);
  const [moveError, setMoveError] = useState<string | null>(null);
  const selected = items.filter(item => checked.includes(item.id));
  const lastPage = Math.max(0, Math.ceil(items.length / PAGE_SIZE) - 1);
  const currentPage = Math.min(page, lastPage);
  const pageItems = items.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE);
  const categoryNames = new Map(categories.map(category => [category.categoryId, category.name]));
  const categoryName = (item: InventoryItem) => categoryNames.get(item.categoryId!) ?? 'Unassigned Items';

  function resetResults() {
    setPage(0);
    setChecked([]);
  }

  async function moveSelected() {
    setMoving(true);
    const failed: number[] = [];
    let error: string | null = null;
    for (const item of selected) {
      try {
        await props.onMove(item.id, destination);
      } catch (cause) {
        failed.push(item.id);
        error = getErrorMessage(cause, 'Unable to move selected items');
      }
    }
    setMoving(false);
    setChecked(failed);
    setMoveError(error);
    if (!failed.length) setMoveOpen(false);
  }

  return <section aria-label="Inventory" className="collection-manager__inventory">
    <div className="collection-manager__pane-heading"><h2>{title}</h2>
      <button type="button" className="btn btn--primary" onClick={onAdd}>+ Item</button>
    </div>
    <div className="collection-manager__filters">
      <input type="search" aria-label="Search items" placeholder="Search items" value={props.search}
        onChange={event => { props.onSearch(event.target.value); resetResults(); }} />
      {!phone && <>
        <select aria-label="Visibility" value={props.visibility}
          onChange={event => { props.onVisibility(event.target.value as InventoryVisibility); resetResults(); }}>
          <option value="all">All visibility</option><option value="public">Public</option><option value="private">Private</option>
        </select>
        <select aria-label="Sort items" value={props.order}
          onChange={event => { props.onOrder(event.target.value as InventoryOrder); setPage(0); }}>
          <option value="ascending">Name A–Z</option><option value="descending">Name Z–A</option>
        </select>
      </>}
    </div>
    <p className="collection-manager__muted" aria-live="polite">{items.length} of {total} items</p>
    {!phone && selected.length > 0 && <div className="collection-manager__bulk">
      <strong>{selected.length} selected</strong>
      <button type="button" onClick={() => { setMoveError(null); setMoveOpen(true); }}>Move selected</button>
      <button type="button" onClick={() => requestPublish(selected.map(item => ({ type: 'item', id: item.id })))}>Publish</button>
      <button type="button" onClick={() => requestUnpublish(selected.map(item => ({ type: 'item', id: item.id })))}>Unpublish</button>
      <button type="button" onClick={() => setChecked([])}>Clear</button>
    </div>}
    {items.length === 0 ? <ContentState kind="empty" title="No items found" /> : phone ?
      <ul className="collection-manager__phone-items">{pageItems.map(item => <li key={item.id}>
        <button type="button" onClick={() => onSelect(item.id)}><strong>{item.name}</strong>
          <small>{categoryName(item)} · {item.effectiveIsPublic ? 'Public' : 'Private'}</small></button>
      </li>)}</ul> :
      <div className="collection-manager__table"><table>
        <thead><tr><th><input type="checkbox" aria-label="Select all items on this page"
          checked={pageItems.every(item => checked.includes(item.id))} onChange={event => {
            const ids = pageItems.map(item => item.id);
            setChecked(event.target.checked ? [...new Set([...checked, ...ids])] : checked.filter(id => !ids.includes(id)));
          }} /></th><th scope="col">Item</th><th scope="col">Category</th><th scope="col">Ownership</th><th scope="col">Visibility</th></tr></thead>
        <tbody>{pageItems.map(item => <tr key={item.id}>
          <td><input type="checkbox" aria-label={`Select ${item.name}`} checked={checked.includes(item.id)}
            onChange={event => setChecked(event.target.checked ? [...checked, item.id] : checked.filter(id => id !== item.id))} /></td>
          <td><button type="button" className="btn btn--link" onClick={() => onSelect(item.id)}>{item.name}</button></td>
          <td>{categoryName(item)}</td><td>{item.userFlag === 'TradeOrSell' ? 'Trade or sell' : item.userFlag}</td>
          <td>{item.effectiveIsPublic ? 'Public' : 'Private'}</td>
        </tr>)}</tbody>
      </table></div>}
    {lastPage > 0 && <div className="collection-manager__pagination">
      <button type="button" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</button>
      <span>Page {currentPage + 1} of {lastPage + 1}</span>
      <button type="button" disabled={currentPage === lastPage} onClick={() => setPage(currentPage + 1)}>Next</button>
    </div>}
    {moveOpen && <ModalDialog label="Move selected items" onClose={() => { if (!moving) setMoveOpen(false); }}>
      <div className="modal">
        <div className="modal__header"><h2>Move selected items</h2></div>
        <div className="modal__body">
          <p>{selected.length} selected</p>
          <fieldset disabled={moving}><CategorySelector categories={categories} label="Destination category"
            nullLabel="Unassigned Items" selectedCategoryId={destination} onChange={setDestination} variant="modal" /></fieldset>
          {moveError && <p role="alert">{moveError}</p>}
        </div>
        <div className="modal__footer">
          <button type="button" className="modal__button modal__button--secondary" disabled={moving} onClick={() => setMoveOpen(false)}>Cancel</button>
          <button type="button" className="modal__button modal__button--primary" disabled={moving || !selected.length} onClick={() => void moveSelected()}>{moving ? 'Moving…' : 'Move items'}</button>
        </div>
      </div>
    </ModalDialog>}
  </section>;
}
