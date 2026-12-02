import { useCallback, useEffect, useMemo, useRef, useState, type ComponentProps, type ReactNode } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { bulkUpdatesApi } from '../api/bulkUpdates';
import { itemsApi } from '../api/items';
import { CategoryManagerModal } from '../components/category';
import { CollectionHeader } from '../components/collection';
import { ManagerCategories } from '../components/collection/ManagerCategories';
import { ManagerInventory } from '../components/collection/ManagerInventory';
import { ManagerPane } from '../components/collection/ManagerPane';
import { BulkUpdateModal, ContentState, PublicBadge, PublishButton } from '../components/common';
import { BulkUpdateStatus } from '../components/common/BulkUpdateStatus';
import ItemEditor from '../components/item/ItemEditor';
import TemplateSelector from '../components/template/TemplateSelector';
import { useCategoriesData, useCollectionsData, useItemsData, useSuggestionsData } from '../contexts/useData';
import { usePublish } from '../contexts/usePublish';
import { useCollectionBulkUpdate } from '../data/bulkUpdates/useCollectionBulkUpdate';
import { CategoryHierarchy } from '../data/categories/CategoryHierarchy';
import { filterInventory, type InventoryItem, type InventoryOrder, type InventoryVisibility } from '../data/items/inventoryFilters';
import { previewPropertyChanges } from '../data/items/previewPropertyChanges';
import { useRecordItemView } from '../data/items/useItemDetails';
import { useCollectionRoute } from '../data/routes/useCollectionRoute';
import { useManagerViewport } from '../data/routes/managerViewport';
import { useUnsavedNavigation } from '../data/shared/useUnsavedNavigation';
import { useAsyncAction } from '../utils/useAsyncAction';
import { getErrorMessage } from '../utils/errorUtils';
import { createEmptyItem } from '../utils/itemUtils';
import { parseRouteId } from '../utils/routeIds';
import type { Category, Collection, Item, ItemProperty } from '../utils/types';
import type { ItemPropertyChangeOffer } from '../data/bulkUpdates/types';
import '../styles/components/CollectionManager.css';

const allCollections = <Link to="/collections">All Collections</Link>;
const isInventoryItem = (item: Item): item is InventoryItem => item.id !== null;
const defaultFilters = { search: '', visibility: 'all', order: 'ascending' } as const;

export default function CollectionManagerView() {
  const { collectionId } = useParams<{ collectionId: string }>();
  const id = parseRouteId(collectionId);
  if (id === null) return <ContentState kind="error" title="Invalid collection link" action={allCollections} />;
  return <ManagerRoute key={id} id={id} />;
}

function ManagerRoute({ id }: { id: number }) {
  const collections = useCollectionsData();
  const categories = useCategoriesData();
  const { loadPropertySuggestions } = useSuggestionsData();
  const route = useCollectionRoute(id, { ...collections, ...categories, loadPropertySuggestions });
  const [initialized, setInitialized] = useState(false);
  const collectionError = collections.collectionsError && <ContentState kind="error" title="Unable to load collections"
    action={<button type="button" onClick={() => void collections.loadCollections()}>Try again</button>}>{collections.collectionsError}</ContentState>;
  const categoryError = categories.categoriesError && <ContentState kind="error" title="Unable to load categories"
    action={<button type="button" onClick={() => void categories.loadCategoriesForCollection(id)}>Try again</button>}>{categories.categoriesError}</ContentState>;

  if (!initialized && collectionError) return collectionError;
  if (!initialized && collections.collectionsLoading) return <ContentState kind="loading" title="Loading collection…" />;
  if (!route.collection) return <ContentState kind="error" title="Collection not found" action={allCollections} />;
  if (!initialized) {
    if (categoryError) return categoryError;
    if (route.categoriesPending) return <ContentState kind="loading" title="Loading categories…" />;
    setInitialized(true);
  }

  return <CollectionManager collection={route.collection} categories={route.categories}
    showAllCollections={collections.collections.length > 1} reorder={categories.reorderCategories}
    refreshErrors={<>{collectionError}{categoryError}</>} />;
}

function CollectionManager({ collection, categories, showAllCollections, reorder, refreshErrors }: {
  collection: Collection;
  categories: Category[];
  showAllCollections: boolean;
  reorder: ReturnType<typeof useCategoriesData>['reorderCategories'];
  refreshErrors: ReactNode;
}) {
  const { collectionId, workspaceId } = collection;
  const { items, itemsLoading, itemsError, loadedItemsCollectionId, loadItemsForCollection, addItem, updateItem, moveItems, deleteItem } = useItemsData();
  const { requestPublish, requestUnpublish } = usePublish();
  const viewport = useManagerViewport();
  const phone = viewport === 'phone';
  const [params, setParams] = useSearchParams();
  const categoryParam = params.get('category');
  const categoryId = parseRouteId(categoryParam ?? undefined);
  const itemParam = params.get('item');
  const itemId = parseRouteId(itemParam ?? undefined);
  const creating = itemParam === 'new';
  const category = categories.find(entry => entry.categoryId === categoryId);
  const title = category?.name ?? 'All items';
  const onCategories = phone && categoryParam === null && itemParam === null;
  const editing = itemParam !== null;
  const [categoryCollapsed, collapseCategories] = useState(false);
  const [inventoryCollapsed, collapseInventory] = useState(false);
  const [categoryEditor, setCategoryEditor] = useState<Category | null | undefined>(undefined);
  const [savedFilters, setFilters] = useState<{
    category: string | null; search: string; visibility: InventoryVisibility; order: InventoryOrder;
  }>({ category: categoryParam, ...defaultFilters });
  const filters = savedFilters.category === categoryParam ? savedFilters : defaultFilters;
  const [status, reportStatus] = useState({ dirty: false, pending: false });
  const [moving, setMoving] = useState(false);
  const [offer, setOffer] = useState<ItemPropertyChangeOffer | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const preview = useRef<AbortController | null>(null);
  const routeSignal = useRef<AbortSignal | undefined>(undefined);
  const categoryAction = useAsyncAction();
  const completeNavigation = useUnsavedNavigation(status.dirty, status.pending || moving);

  const refresh = useCallback(() => {
    void loadItemsForCollection(collectionId, { signal: routeSignal.current });
  }, [collectionId, loadItemsForCollection]);
  useEffect(() => {
    const controller = new AbortController();
    routeSignal.current = controller.signal;
    refresh();
    return () => controller.abort();
  }, [refresh]);
  useEffect(() => () => preview.current?.abort(), []);
  const bulk = useCollectionBulkUpdate(collectionId, bulkUpdatesApi, refresh);

  const collectionItems = items.filter(isInventoryItem).filter(item => item.collectionId === collectionId && item.workspaceId === workspaceId);
  const inventoryReady = loadedItemsCollectionId === collectionId || collectionItems.length > 0 || creating;
  const itemLoadError = itemsError && <ContentState kind="error" title="Unable to load items"
    action={<button type="button" onClick={() => refresh()}>Try again</button>}>{itemsError}</ContentState>;
  const hierarchy = useMemo(() => new CategoryHierarchy(categories), [categories]);
  const descendants = hierarchy.descendantIds(categoryId);
  const scoped = categoryId === null ? collectionItems : collectionItems.filter(item => item.categoryId === null
    ? category?.isSystem && category.name === 'Unassigned Items'
    : descendants.has(item.categoryId));
  const filtered = filterInventory(scoped, { ...filters, visibility: phone ? 'all' : filters.visibility });
  const selectedItem = collectionItems.find(item => item.id === itemId);

  function selectCategory(id: number | null) {
    setParams({ category: id === null ? 'all' : String(id) });
  }

  function openItem(id: number | 'new') {
    const next = new URLSearchParams(params);
    next.set('item', String(id));
    setParams(next);
  }

  function backToInventory() {
    const next = new URLSearchParams(params);
    next.delete('item');
    if (phone && !next.has('category')) next.set('category', 'all');
    setParams(next);
  }

  function leaveAfterSave(signal: AbortSignal | undefined) {
    if (signal?.aborted) return false;
    reportStatus({ dirty: false, pending: false });
    completeNavigation(backToInventory);
    return true;
  }

  async function saveItem(draft: Item) {
    const signal = routeSignal.current;
    if (draft.id === null) {
      await addItem(draft);
      leaveAfterSave(signal);
      return;
    }
    const saved = await updateItem(draft.id, draft);
    if (!leaveAfterSave(signal)) return;
    preview.current?.abort();
    const controller = new AbortController();
    preview.current = controller;
    setOffer(null);
    setPreviewError(null);
    try {
      const changes = await previewPropertyChanges(selectedItem!.properties, saved, categories, bulkUpdatesApi, controller.signal);
      if (!controller.signal.aborted) setOffer(changes);
    } catch (error) {
      if (!controller.signal.aborted) setPreviewError(getErrorMessage(error, 'Unable to check related items'));
    }
  }

  async function removeItem(id: number) {
    const signal = routeSignal.current;
    await deleteItem(id);
    leaveAfterSave(signal);
  }

  async function moveSelection(ids: number[], destination: number | null) {
    setMoving(true);
    try {
      return await moveItems(ids, destination);
    } finally {
      setMoving(false);
    }
  }

  const categoryNavigation = <ManagerCategories categories={categories} selected={categoryId} phone={phone}
    busy={categoryAction.pending} onSelect={selectCategory} onEdit={setCategoryEditor}
    onReorder={updates => void categoryAction.run(() => reorder(updates), 'Unable to reorder categories')} />;
  const inventory = <ManagerInventory key={categoryParam} items={filtered} total={scoped.length} title={title}
    categories={categories} phone={phone} search={filters.search} visibility={filters.visibility} order={filters.order}
    onSearch={search => setFilters({ ...filters, category: categoryParam, search })}
    onVisibility={visibility => setFilters({ ...filters, category: categoryParam, visibility })}
    onOrder={order => setFilters({ ...filters, category: categoryParam, order })} onSelect={openItem} onAdd={() => openItem('new')}
    moving={moving} onMove={moveSelection} />;

  return <div className="collection-manager" data-viewport={viewport} data-categories-collapsed={categoryCollapsed}>
    <CollectionHeader collection={collection} showAllCollections={showAllCollections}
      actions={<><Link to={`/collections/${collectionId}`}>Overview</Link>{collection.effectiveIsPublic ?
        <PublicBadge effectiveIsPublic onUnpublish={() => requestUnpublish([{ type: 'collection', id: collectionId }])} /> :
        <PublishButton onPublish={() => requestPublish([{ type: 'collection', id: collectionId }])} />}</>} />
    <div className="collection-manager__layout">
      {!phone && <ManagerPane name="Categories" className="collection-manager__category-pane" collapsed={categoryCollapsed}
        onToggle={() => collapseCategories(value => !value)}>{categoryNavigation}</ManagerPane>}
      <main className="collection-manager__main">
        {refreshErrors}
        <BulkUpdateStatus job={bulk.job} error={bulk.error} onRetry={bulk.retry} />
        {categoryAction.error && <p role="alert">{categoryAction.error}</p>}
        {previewError && <ContentState kind="error" title="Item saved; related items could not be checked">{previewError}</ContentState>}
        {onCategories ? <>{categoryNavigation}<MobileAppLinks /></> :
          !editing && categoryParam !== null && categoryParam !== 'all' && !category ?
            <ContentState kind="error" title="Category not found"
              action={<button type="button" onClick={() => setParams({})}>Categories</button>} /> :
          <>
            {phone && !editing && <button type="button" onClick={() => setParams({})}>← Categories</button>}
            {editing && <div className="collection-manager__toolbar">
              <button type="button" onClick={backToInventory}>{phone ? '← Inventory' : '← Full inventory'}</button>
            </div>}
            {inventoryReady && itemLoadError}
            {!inventoryReady && itemLoadError ? itemLoadError :
              !inventoryReady && itemsLoading ?
                <ContentState kind="loading" title="Loading items…" /> :
              !editing ? inventory :
              <div className="collection-manager__editor-layout" data-inventory-collapsed={inventoryCollapsed}>
                {!phone && <ManagerPane name="Inventory" className="collection-manager__reference" collapsed={inventoryCollapsed}
                  onToggle={() => collapseInventory(value => !value)}>
                  <InventoryReference items={filtered} title={title} selected={itemId} onSelect={openItem} onAdd={() => openItem('new')} />
                </ManagerPane>}
                <div className="collection-manager__editor">
                  {creating ? <CreateManagedItem key={categoryId} collection={collection} categoryId={categoryId} categories={categories}
                    onSave={saveItem} onCancel={() => completeNavigation(backToInventory)} onStatus={reportStatus} /> :
                    selectedItem ? <ManagedItemEditor key={selectedItem.id} item={selectedItem} categories={categories} collection={collection}
                      onSave={saveItem} onDelete={removeItem} onCancel={() => completeNavigation(backToInventory)} onStatusChange={reportStatus} /> :
                      <ContentState kind="error" title="Item not found" />}
                </div>
              </div>}
          </>}
      </main>
    </div>
    {categoryEditor !== undefined && <CategoryManagerModal isOpen collectionId={collectionId} initialCategory={categoryEditor}
      initialParentId={category?.isSystem ? null : categoryId} onClose={() => { setCategoryEditor(undefined); refresh(); }} />}
    {offer && <BulkUpdateModal isOpen {...offer} onClose={() => setOffer(null)} onComplete={refresh} />}
  </div>;
}

function MobileAppLinks() {
  const ios = import.meta.env.VITE_IOS_APP_URL;
  const android = import.meta.env.VITE_ANDROID_APP_URL;
  if (!ios && !android) return null;

  return <aside className="collection-manager__app-links" aria-label="OneBigHead app">
    <h3>Manage collections in the app</h3>
    <p>Download OneBigHead to edit and reorder categories and update items in bulk.</p>
    {ios && <a href={ios}>App Store</a>}
    {android && <a href={android}>Google Play</a>}
  </aside>;
}

function ManagedItemEditor({ item, ...props }: Omit<ComponentProps<typeof ItemEditor>, 'item' | 'inline'> & { item: InventoryItem }) {
  useRecordItemView(item.id, itemsApi.recordView);
  return <ItemEditor {...props} item={item} inline />;
}

function CreateManagedItem({ collection, categories, categoryId, onSave, onCancel, onStatus }: {
  collection: Collection;
  categories: Category[];
  categoryId: number | null;
  onSave: (item: Item) => Promise<void>;
  onCancel: () => void;
  onStatus: (status: { dirty: boolean; pending: boolean }) => void;
}) {
  const [template, select] = useState<{ properties: ItemProperty[]; templateKey: string | null } | null>(null);
  if (!template) return <TemplateSelector inline isOpen collectionId={collection.collectionId} categoryId={categoryId}
    onSelect={select} onClose={onCancel} />;
  const item = { ...createEmptyItem(categoryId, collection.collectionId, collection.workspaceId, template.templateKey),
    properties: template.properties };
  return <ItemEditor inline item={item} categories={categories} collection={collection} onSave={onSave}
    onCancel={onCancel} onStatusChange={onStatus} />;
}

function InventoryReference({ items, title, selected, onSelect, onAdd }: {
  items: InventoryItem[];
  title: string;
  selected: number | null;
  onSelect: (id: number) => void;
  onAdd: () => void;
}) {
  const [query, setQuery] = useState('');
  const matches = items.filter(item => item.name.toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <div className="collection-manager__pane-heading"><h2>Inventory</h2><button type="button" className="btn btn--primary" onClick={onAdd}>+ Item</button></div>
    <p className="collection-manager__muted">{title} · {matches.length} items</p>
    <input type="search" aria-label="Find in inventory" placeholder="Find an item" value={query} onChange={event => setQuery(event.target.value)} />
    {matches.length ? <ul className="collection-manager__reference-items">{matches.map(item => <li key={item.id}>
      <button type="button" aria-current={item.id === selected} onClick={() => onSelect(item.id)}>{item.name}</button>
    </li>)}</ul> : <p>No matching items.</p>}
  </>;
}
