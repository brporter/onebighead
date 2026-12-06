import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { DragEndEvent } from '@dnd-kit/core';
import type { ReactNode } from 'react';
import CollectionManagerView from '../../src/views/CollectionManagerView';
import { useCollectionsData } from '../../src/contexts/useData';
import { bulkUpdatesApi } from '../../src/api/bulkUpdates';
import { itemsApi } from '../../src/api/items';
import { createMockCategory, createMockCollection, createMockDataContextValue, createMockItem } from '../testUtils/factories';
import { deferred } from '../testUtils/deferred';

const publish = vi.hoisted(() => ({ requestPublish: vi.fn(), requestUnpublish: vi.fn() }));
const drag = vi.hoisted(() => ({ end: vi.fn<(event: DragEndEvent) => void>() }));
vi.mock('../../src/contexts/usePublish', () => ({ usePublish: () => publish }));
vi.mock('@dnd-kit/core', async importOriginal => ({
  ...await importOriginal<typeof import('@dnd-kit/core')>(),
  DndContext: ({ onDragEnd, children }: { onDragEnd: typeof drag.end; children: ReactNode }) => {
    drag.end = onDragEnd;
    return children;
  },
}));
vi.mock('../../src/contexts/useData', async () => {
  const { mockDataHooks } = await import('../testUtils/mockDataHooks');
  return mockDataHooks({ useData: vi.fn() });
});
vi.mock('../../src/api/bulkUpdates', () => ({
  bulkUpdatesApi: { preview: vi.fn(), getCollectionStatus: vi.fn().mockResolvedValue(null), getStatus: vi.fn() },
}));
vi.mock('../../src/api/items', () => ({ itemsApi: { recordView: vi.fn().mockResolvedValue(undefined) } }));

const collection = createMockCollection({ name: 'Field Library' });
const root = createMockCategory({ categoryId: 2, name: 'Field guides' });
const birds = createMockCategory({ categoryId: 3, name: 'Birds', parentCategoryId: 2 });
const unassigned = createMockCategory({ categoryId: 4, name: 'Unassigned Items', isSystem: true });
const bird = createMockItem({ id: 8, categoryId: 3, name: 'Birds of the Midwest', effectiveIsPublic: true,
  properties: [{ category: 'Details', name: 'Author', value: 'Mara Ellis' }] });
const otherBird = createMockItem({ id: 9, categoryId: 3, name: 'Shorebirds', summary: 'Birds of the Midwest companion' });
const legacy = createMockItem({ id: 10, categoryId: null, name: 'Legacy note' });
let data: ReturnType<typeof createMockDataContextValue>;
let router: ReturnType<typeof createMemoryRouter>;

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const editName = () => screen.getByRole('textbox', { name: 'Name' });
function renderRoute(search = '', id = '1') {
  vi.mocked(useCollectionsData).mockReturnValue(data);
  router = createMemoryRouter([
    { path: '/collections/:collectionId/manage', element: <CollectionManagerView /> },
  ], { initialEntries: [`/collections/${id}/manage${search}`] });
  return render(<RouterProvider router={router} />);
}

async function updateData(values: Partial<typeof data>) {
  Object.assign(data, values);
  await act(async () => { await router.navigate(router.state.location.search || '.', { replace: true }); });
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(bulkUpdatesApi.preview).mockResolvedValue({ affectedItemCount: 0 });
  data = createMockDataContextValue({
    collections: [collection], currentCollection: collection, categories: [root, birds, unassigned],
    items: [bird, otherBird, legacy, createMockItem({ id: null, name: 'Draft item' }),
      createMockItem({ id: 11, collectionId: 2, name: 'Other collection item' }),
      createMockItem({ id: 12, workspaceId: 2, name: 'Other workspace item' })],
    addItem: vi.fn().mockResolvedValue(13),
    updateItem: vi.fn(async (id, updates) => ({ ...bird, id, ...updates })),
    deleteItem: vi.fn().mockResolvedValue(undefined),
    fetchItemTemplates: vi.fn().mockResolvedValue([]),
    loadCollectionTemplates: vi.fn().mockResolvedValue([]),
    getCategoryTemplates: vi.fn().mockResolvedValue([]),
  });
});

afterEach(() => {
  cleanup();
  router?.dispose();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

it('shows a scoped inventory with hierarchy, search, sort, and effective visibility', async () => {
  const user = userEvent.setup();
  renderRoute();
  expect(data.loadItemsForCollection).toHaveBeenCalledWith(1, { signal: expect.any(AbortSignal) });
  expect(screen.queryByRole('link', { name: 'Overview' })).not.toBeInTheDocument();
  expect(button('+ Category')).toHaveClass('btn--primary', 'collection-manager__category-add');
  expect(button('+ Item')).toHaveClass('btn--primary');
  expect(button('Legacy note')).toBeVisible();
  for (const foreign of ['Other collection item', 'Other workspace item', 'Draft item']) {
    expect(screen.queryByText(foreign)).not.toBeInTheDocument();
  }
  await user.click(button('Field guides'));
  expect(router.state.location.search).toBe('?category=2');
  expect(button('Birds of the Midwest')).toBeVisible();
  expect(screen.queryByRole('button', { name: 'Legacy note' })).not.toBeInTheDocument();
  await user.selectOptions(screen.getByRole('combobox', { name: 'Sort items' }), 'descending');
  expect(within(screen.getByRole('table')).getAllByRole('button').map(item => item.textContent)).toEqual(['Shorebirds', 'Birds of the Midwest']);
  await user.selectOptions(screen.getByRole('combobox', { name: 'Visibility' }), 'private');
  expect(screen.queryByRole('button', { name: 'Birds of the Midwest' })).not.toBeInTheDocument();
  await user.type(screen.getByRole('searchbox', { name: 'Search items' }), 'companion');
  expect(button('Shorebirds')).toBeVisible();
  await user.clear(screen.getByRole('searchbox', { name: 'Search items' }));
  await user.click(button('Unassigned Items'));
  expect(button('Legacy note')).toBeVisible();
});

it('shows the item editor without inventory or a Back button and preserves category and search on browser Back', async () => {
  const user = userEvent.setup();
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
  renderRoute('?category=3');
  await user.type(screen.getByRole('searchbox', { name: 'Search items' }), 'midwest');
  await user.click(button(/Birds of the Midwest/));
  expect(editName()).toHaveValue(bird.name);
  expect(itemsApi.recordView).toHaveBeenCalledWith(bird.id);
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  const properties = screen.getByRole('heading', { name: 'Properties' });
  expect(properties.compareDocumentPosition(screen.getByLabelText('Summary')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.getByLabelText('Summary').closest('.item-editor__description-fields'))
    .toContainElement(screen.getByLabelText('Description'));
  expect(screen.getByDisplayValue('Mara Ellis')).toBeInTheDocument();
  expect(screen.queryByRole('complementary', { name: 'Inventory' })).not.toBeInTheDocument();
  expect(screen.queryByRole('region', { name: 'Inventory' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Back' })).not.toBeInTheDocument();
  expect(screen.getAllByRole('button', { name: /^(Save Changes|Delete|Cancel)$/ }).map(action => action.textContent))
    .toEqual(['Delete', 'Cancel', 'Save Changes']);
  expect(button('Save Changes')).toHaveClass('detail__btn--primary');
  await user.click(button('Collapse categories'));
  expect(button('Categories')).toHaveFocus();
  await user.click(button('Categories'));
  await user.type(editName(), ' draft');
  await act(async () => { await router.navigate(-1); });
  expect(editName()).toHaveValue('Birds of the Midwest draft');
  expect(confirm).toHaveBeenCalledOnce();
  confirm.mockReturnValue(true);
  await act(async () => { await router.navigate(-1); });
  expect(router.state.location.search).toBe('?category=3');
  expect(screen.getByRole('searchbox', { name: 'Search items' })).toHaveValue('midwest');
});

it('starts on phone categories, then opens inventory, inline template choice, and the item editor', async () => {
  const user = userEvent.setup();
  const matchMedia = window.matchMedia;
  const media = { ...matchMedia('(max-width: 560px)'), matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() };
  vi.spyOn(window, 'matchMedia').mockReturnValue(media);
  const view = renderRoute();
  expect(screen.getByRole('heading', { name: 'Categories' })).toBeVisible();
  expect(screen.queryByRole('region', { name: 'Inventory' })).not.toBeInTheDocument();
  expect(media.addEventListener).toHaveBeenCalledWith('change', expect.any(Function));
  await user.click(button('Birds'));
  expect(screen.getByRole('region', { name: 'Inventory' })).toBeVisible();
  expect(button('← Categories')).toHaveClass('collection-manager__categories-back');
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
  expect(screen.queryByText('Legacy note')).not.toBeInTheDocument();
  await user.click(button(/Birds of the Midwest/));
  expect(editName()).toHaveValue(bird.name);
  expect(screen.queryByRole('complementary', { name: 'Inventory' })).not.toBeInTheDocument();
  await user.click(button('Cancel'));
  await user.type(screen.getByRole('searchbox', { name: 'Search items' }), 'midwest');
  await user.click(button('+ Item'));
  expect(screen.getByRole('heading', { name: 'Choose a Template' })).toBeVisible();
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  await user.click(button('Start from scratch'));
  await user.type(editName(), 'New field guide');
  await user.click(button('Create Item'));
  await waitFor(() => expect(data.addItem).toHaveBeenCalledWith(expect.objectContaining({ name: 'New field guide', categoryId: 3 })));
  expect(await screen.findByRole('region', { name: 'Inventory' })).toBeInTheDocument();
  await user.click(button('← Categories'));
  expect(screen.getByRole('heading', { name: 'Categories' })).toBeVisible();
  await user.click(button('All items'));
  expect(router.state.location.search).toBe('?category=all');
  expect(screen.getByRole('searchbox', { name: 'Search items' })).toHaveValue('');
  view.unmount();
  expect(media.removeEventListener).toHaveBeenCalledWith('change', expect.any(Function));
});

it('loads a direct phone item link and backs out to all items when there is no category in the URL', async () => {
  const user = userEvent.setup();
  vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue('iPhone');
  renderRoute('?item=8');
  expect(editName()).toHaveValue(bird.name);
  await user.click(button('Cancel'));
  expect(router.state.location.search).toBe('?category=all');
});

it.each([
  ['https://apps.apple.com/app/example', '', 'App Store'],
  ['', 'https://play.google.com/store/apps/details?id=example', 'Google Play'],
] as const)('shows the configured mobile app download link (%s, %s)', (ios, android, label) => {
  vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue('Android Mobile');
  vi.stubEnv('VITE_IOS_APP_URL', ios);
  vi.stubEnv('VITE_ANDROID_APP_URL', android);
  renderRoute();
  expect(screen.getByRole('complementary', { name: 'OneBigHead app' })).toBeVisible();
  expect(screen.getByRole('link', { name: label })).toHaveAttribute('href', ios || android);
});

it('opens the category create and edit forms directly, including the current parent for a new category', async () => {
  const user = userEvent.setup();
  renderRoute('?category=2');
  await user.click(button('+ Category'));
  const add = await screen.findByRole('dialog', { name: 'Add category' });
  await user.type(within(add).getByRole('textbox', { name: /^Name/ }), 'Insects');
  await user.click(within(add).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(data.addCategory).toHaveBeenCalledWith(expect.objectContaining({ name: 'Insects', parentCategoryId: 2 })));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  await user.click(button('Edit Birds'));
  const edit = await screen.findByRole('dialog', { name: 'Edit category' });
  expect(within(edit).getByRole('textbox', { name: /^Name/ })).toHaveValue('Birds');
  await user.click(within(edit).getByRole('button', { name: 'Cancel' }));
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  expect(data.loadItemsForCollection).toHaveBeenCalledTimes(3);
});

it('creates a root category when the current category is a system category', async () => {
  const user = userEvent.setup();
  renderRoute('?category=4');
  await user.click(button('+ Category'));
  const dialog = await screen.findByRole('dialog', { name: 'Add category' });
  await user.type(within(dialog).getByRole('textbox', { name: /^Name/ }), 'Other');
  await user.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(data.addCategory).toHaveBeenCalledWith(expect.objectContaining({ parentCategoryId: null })));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});

it('uses the repository reorder operation and reports a failed drop', async () => {
  data.categories = [...data.categories, createMockCategory({ categoryId: 5, name: 'Maps', sortOrder: 1 })];
  vi.mocked(data.reorderCategories).mockRejectedValue(new Error('Cannot reorder while updating'));
  renderRoute();
  act(() => drag.end({ active: { id: 5 }, over: { id: 2 } } as DragEndEvent));
  expect(await screen.findByRole('alert')).toHaveTextContent('Cannot reorder while updating');
  expect(data.reorderCategories).toHaveBeenCalledWith([{ categoryId: 5, sortOrder: 0 }, { categoryId: 2, sortOrder: 1 }]);
});

it('hides inventory and the Back button during item creation and returns to the selected category on Cancel', async () => {
  const user = userEvent.setup();
  renderRoute('?category=3');
  await user.click(button('+ Item'));
  expect(await screen.findByRole('heading', { name: 'Choose a Template' })).toBeVisible();
  expect(screen.queryByRole('button', { name: 'Close' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Back' })).not.toBeInTheDocument();
  expect(screen.queryByRole('complementary', { name: 'Inventory' })).not.toBeInTheDocument();
  expect(screen.queryByRole('region', { name: 'Inventory' })).not.toBeInTheDocument();
  await user.click(button('Start from scratch'));
  expect(editName()).toBeVisible();
  expect(screen.getByLabelText('Summary').closest('.item-editor__description-fields'))
    .toContainElement(screen.getByLabelText('Description'));
  expect(screen.getAllByRole('button', { name: /^(Create Item|Delete|Cancel)$/ }).map(action => action.textContent))
    .toEqual(['Cancel', 'Create Item']);
  expect(screen.queryByRole('button', { name: 'Back' })).not.toBeInTheDocument();
  expect(screen.queryByRole('complementary', { name: 'Inventory' })).not.toBeInTheDocument();
  expect(screen.queryByRole('region', { name: 'Inventory' })).not.toBeInTheDocument();
  await user.click(button('Cancel'));
  expect(router.state.location.search).toBe('?category=3');
  expect(screen.getByRole('region', { name: 'Inventory' })).toBeVisible();
  expect(button('Shorebirds')).toBeVisible();
});

it('publishes the current collection through the publication workflow', async () => {
  const user = userEvent.setup();
  renderRoute();
  await user.click(button('Publish'));
  expect(publish.requestPublish).toHaveBeenCalledWith([{ type: 'collection', id: 1 }]);
});

it('unpublishes a public collection and provides the workspace collection index', async () => {
  const user = userEvent.setup();
  data.collections = [{ ...collection, effectiveIsPublic: true }, createMockCollection({ collectionId: 2 })];
  renderRoute();
  await user.click(button(/Unpublish/));
  expect(publish.requestUnpublish).toHaveBeenCalledWith([{ type: 'collection', id: 1 }]);
  expect(screen.getByRole('link', { name: '← All Collections' })).toBeVisible();
});

it('saves an item, then reviews structural property changes from the inventory', async () => {
  const user = userEvent.setup();
  vi.mocked(bulkUpdatesApi.preview).mockResolvedValue({ affectedItemCount: 2 });
  renderRoute('?category=3&item=8');
  await user.clear(screen.getByLabelText('Property name'));
  await user.type(screen.getByLabelText('Property name'), 'Lead author');
  await user.click(button('Save Changes'));
  expect(await screen.findByRole('dialog', { name: 'Bulk property update' })).toBeVisible();
  expect(router.state.location.search).toBe('?category=3');
  expect(data.updateItem).toHaveBeenCalledWith(8, expect.objectContaining({
    properties: [{ category: 'Details', name: 'Lead author', value: 'Mara Ellis' }],
  }));
  await user.click(button('Skip'));
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

it('reports a failed property preview without repeating a successful item save', async () => {
  const user = userEvent.setup();
  vi.mocked(bulkUpdatesApi.preview).mockRejectedValue(new Error('Preview offline'));
  renderRoute('?item=8');
  await user.type(screen.getByLabelText('Property name'), ' change');
  await user.click(button('Save Changes'));
  expect(await screen.findByText('Preview offline')).toBeVisible();
  expect(data.updateItem).toHaveBeenCalledOnce();
});

it('returns to the inventory after deleting, using browser Back from the template picker, or cancelling the editor', async () => {
  const user = userEvent.setup();
  renderRoute('?item=8');
  await user.click(button('Delete'));
  await user.click(within(screen.getByRole('dialog', { name: 'Delete Item' })).getByRole('button', { name: 'Delete' }));
  await waitFor(() => expect(router.state.location.search).toBe(''));
  expect(data.deleteItem).toHaveBeenCalledWith(8);
  await user.click(button('+ Item'));
  await act(async () => { await router.navigate(-1); });
  expect(router.state.location.search).toBe('');
  await user.click(button('Birds of the Midwest'));
  await user.click(button('Cancel'));
  expect(router.state.location.search).toBe('');
});

it('blocks browser Back while moving and keeps failed items available for retry', async () => {
  const user = userEvent.setup();
  const move = deferred<{ failed: number[]; error: string }>();
  vi.mocked(data.moveItems).mockReturnValueOnce(move.promise);
  renderRoute();
  await user.click(button('Birds'));
  await user.click(screen.getByRole('checkbox', { name: 'Select all items on this page' }));
  await user.click(button('Move selected'));
  await user.click(button('Move items'));
  expect(data.moveItems).toHaveBeenCalledWith([8, 9], null);
  await act(async () => { await router.navigate(-1); });
  expect(router.state.location.search).toBe('?category=3');
  expect(button('Moving…')).toBeDisabled();
  await act(async () => { move.resolve({ failed: [9], error: 'Could not move Shorebirds' }); });
  expect(screen.getByRole('alert')).toHaveTextContent('Could not move Shorebirds');
  await user.click(button('Move items'));
  expect(data.moveItems).toHaveBeenLastCalledWith([9], null);
  expect(screen.queryByRole('dialog', { name: 'Move selected items' })).not.toBeInTheDocument();
  await act(async () => { await router.navigate(-1); });
  expect(router.state.location.search).toBe('');
});

it.each([['+ Category', 'Add category'], ['Edit Birds', 'Edit category']])(
  'keeps %s open when the category modal refreshes categories', async (trigger, title) => {
    const user = userEvent.setup();
    const request = deferred<void>();
    vi.mocked(data.loadCategoriesForCollection).mockReturnValueOnce(request.promise);
    renderRoute();
    await user.click(button(trigger));
    expect(data.loadCategoriesForCollection).toHaveBeenCalledWith(1, expect.objectContaining({ throwOnError: true }));
    await updateData({ categoriesLoading: true });
    expect(screen.getByRole('dialog', { name: title })).toBeVisible();
    await updateData({ categoriesLoading: false });
    await act(async () => { request.resolve(); });
    expect(within(screen.getByRole('dialog', { name: title })).getByLabelText(/^Name/)).toBeVisible();
  },
);

it('keeps an item draft through same-collection refreshes and offers local retries on failure', async () => {
  const user = userEvent.setup();
  renderRoute('?item=8');
  await user.type(editName(), ' draft');
  await updateData({ collectionsLoading: true, categoriesLoading: true, itemsLoading: true });
  expect(editName()).toHaveValue(`${bird.name} draft`);
  await updateData({
    collectionsLoading: false, categoriesLoading: false, itemsLoading: false,
    collectionsError: 'Collections offline', categoriesError: 'Categories offline', itemsError: 'Items offline',
  });
  for (const error of ['Collections offline', 'Categories offline', 'Items offline']) {
    expect(screen.getByText(error)).toBeVisible();
  }
  expect(editName()).toHaveValue(`${bird.name} draft`);
  await updateData({
    collectionsError: null, categoriesError: null, itemsError: null,
    collections: [{ ...collection, name: 'Field Library refreshed' }],
    items: [{ ...bird, effectiveIsPublic: false }, otherBird, legacy],
  });
  expect(screen.getByRole('heading', { name: 'Field Library refreshed' })).toBeVisible();
  expect(editName()).toHaveValue(`${bird.name} draft`);
});

it('keeps a dirty item editor mounted when its inventory category is deleted', async () => {
  const user = userEvent.setup();
  const deletion = deferred<void>();
  vi.mocked(data.deleteCategory).mockReturnValueOnce(deletion.promise);
  renderRoute('?category=3&item=8');
  await user.type(editName(), ' draft');
  await user.click(button('Edit Birds'));
  const editor = await screen.findByRole('dialog', { name: 'Edit category' });
  await user.click(within(editor).getByRole('button', { name: 'Delete' }));
  const confirmation = screen.getByRole('dialog', { name: 'Delete Category' });
  await user.click(within(confirmation).getByRole('button', { name: 'Delete' }));
  expect(data.deleteCategory).toHaveBeenCalledWith(3);
  await updateData({
    categories: [root, unassigned],
    items: [{ ...bird, categoryId: unassigned.categoryId }, otherBird, legacy],
  });
  await act(async () => { deletion.resolve(); });
  expect(editName()).toHaveValue(`${bird.name} draft`);
  expect(screen.queryByText('Category not found')).not.toBeInTheDocument();

  const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
  await user.click(button('Cancel'));
  expect(confirm).toHaveBeenCalledOnce();
  expect(editName()).toHaveValue(`${bird.name} draft`);
  await user.click(button('Cancel'));
  expect(screen.getByText('Category not found')).toBeVisible();
});

it('prevents creating an item in a missing category from a direct link', async () => {
  renderRoute('?category=99&item=new');
  expect(screen.getByText('Category not found')).toBeVisible();
  await userEvent.click(button('Categories'));
  expect(router.state.location.search).toBe('');
  expect(button('Birds of the Midwest')).toBeVisible();
});

it('retains an empty initialized inventory and its search during a failed refresh', async () => {
  Object.assign(data, { items: [], loadedItemsCollectionId: 1 });
  renderRoute('?category=all');
  await userEvent.type(screen.getByRole('searchbox', { name: 'Search items' }), 'owl');
  await updateData({ itemsLoading: true });
  expect(screen.queryByText('Loading items…')).not.toBeInTheDocument();
  await updateData({ itemsLoading: false, itemsError: 'Items offline' });
  expect(screen.getByText('Items offline')).toBeVisible();
  expect(screen.getByRole('searchbox', { name: 'Search items' })).toHaveValue('owl');
});

it.each([false, true])('cancels a stale property review after leaving the collection when it fails: %s', async failed => {
  const user = userEvent.setup();
  const review = deferred<{ affectedItemCount: number }>();
  vi.mocked(bulkUpdatesApi.preview).mockReturnValue(review.promise);
  const view = renderRoute('?item=8');
  await user.type(screen.getByLabelText('Property name'), ' change');
  await user.click(button('Save Changes'));
  expect(bulkUpdatesApi.preview).toHaveBeenCalled();
  const signal = vi.mocked(bulkUpdatesApi.preview).mock.calls[0][1]!.signal!;
  view.unmount();
  expect(signal.aborted).toBe(true);
  await act(async () => {
    if (failed) {
      review.reject(new Error('Aborted'));
      await expect(review.promise).rejects.toThrow('Aborted');
    } else {
      review.resolve({ affectedItemCount: 5 });
      await review.promise;
    }
  });
});

it.each(['create', 'update', 'delete'] as const)('ignores a %s that finishes after the manager unmounts', async action => {
  const user = userEvent.setup();
  const settled = deferred<void>();
  vi.spyOn(window, 'confirm').mockReturnValue(true);
  vi.mocked(data.addItem).mockImplementationOnce(async () => { await settled.promise; return 13; });
  vi.mocked(data.updateItem).mockImplementationOnce(async (_id, draft) => { await settled.promise; return { ...bird, ...draft }; });
  vi.mocked(data.deleteItem).mockReturnValueOnce(settled.promise);
  const initialSearch = action === 'create' ? '?category=3&item=new' : '?category=3&item=8';
  const view = renderRoute(initialSearch);
  if (action === 'create') {
    await user.click(await screen.findByRole('button', { name: 'Start from scratch' }));
    await user.type(editName(), 'New bird');
    await user.click(button('Create Item'));
    expect(data.addItem).toHaveBeenCalledOnce();
  } else if (action === 'update') {
    await user.type(screen.getByLabelText('Property name'), ' change');
    await user.click(button('Save Changes'));
    expect(data.updateItem).toHaveBeenCalledOnce();
  } else {
    await user.click(button('Delete'));
    await user.click(within(screen.getByRole('dialog', { name: 'Delete Item' })).getByRole('button', { name: 'Delete' }));
    expect(data.deleteItem).toHaveBeenCalledOnce();
  }
  const navigate = vi.spyOn(router, 'navigate');
  view.unmount();
  await act(async () => { settled.resolve(); });
  expect(navigate).not.toHaveBeenCalled();
  expect(router.state.location.search).toBe(initialSearch);
  expect(bulkUpdatesApi.preview).not.toHaveBeenCalled();
});

it.each([
  [{ collectionsError: 'Collections offline' }, 'Unable to load collections', 'loadCollections'],
  [{ categoriesError: 'Categories offline' }, 'Unable to load categories', 'loadCategoriesForCollection'],
  [{ itemsError: 'Items offline', items: [] }, 'Unable to load items', 'loadItemsForCollection'],
] as const)('offers retry for %j', async (state, message, retry) => {
  Object.assign(data, state);
  renderRoute();
  expect(screen.getByText(message)).toBeVisible();
  const calls = vi.mocked(data[retry]).mock.calls.length;
  await userEvent.click(button('Try again'));
  expect(data[retry]).toHaveBeenCalledTimes(calls + 1);
});

it.each([
  [{ collectionsLoading: true }, 'Loading collection…'],
  [{ categoriesLoading: true }, 'Loading categories…'],
  [{ itemsLoading: true, items: [] }, 'Loading items…'],
  [{ collections: [] }, 'Collection not found'],
] as const)('shows collection resource state %j', (state, name) => {
  Object.assign(data, state);
  renderRoute();
  expect(screen.getByText(name)).toBeVisible();
});

it('handles invalid collection, category, and item links', async () => {
  const invalid = renderRoute('', 'invalid');
  expect(screen.getByText('Invalid collection link')).toBeVisible();
  invalid.unmount();
  router.dispose();
  renderRoute('?category=99');
  expect(screen.getByText('Category not found')).toBeVisible();
  await userEvent.click(button('Categories'));
  expect(router.state.location.search).toBe('');
  await act(async () => { await router.navigate('?item=99'); });
  expect(screen.getByText('Item not found')).toBeVisible();
});
