import { useCallback, useEffect, useRef, useState } from 'react';
import type { Item } from '../../utils/types';
import type { ItemGateway } from '../contracts';
import { LruCache } from '../shared/LruCache';
import { useAsyncResource, type ResourceLoadOptions } from '../shared/useAsyncResource';
import type { ItemRecords } from './ItemRecords';

interface CachedItems { items: Item[]; etag: string | null }
type ListScope = 'category' | 'collection';
interface ActiveList { scope: ListScope; id: number; key: string; signal?: AbortSignal }

/** Category membership comes from list reads; individual records never add list members. */
export function useCategoryItems(gateway: Pick<ItemGateway, 'getAll'>, records: ItemRecords) {
  const resource = useAsyncResource<Item[]>([], 'Failed to fetch items');
  const { setData, load } = resource;
  const [loadedItemsCollectionId, setLoadedItemsCollectionId] = useState<number | null>(null);
  const cache = useRef(new LruCache<string, CachedItems>(20));
  const lifetime = useRef({ mounted: true, request: 0, generation: 0,
    pending: null as { revalidateOnAbort: boolean } | null, active: null as ActiveList | null });

  useEffect(() => {
    const current = lifetime.current;
    current.mounted = true;
    return () => { current.mounted = false; current.request++; };
  }, []);

  const clearCache = useCallback(() => { cache.current.clear(); }, []);

  const readList = useCallback(async function readList(list: ActiveList, options?: ResourceLoadOptions) {
    const current = lifetime.current;
    if (!current.mounted) return;
    const { scope, id, key, signal } = list;
    const collectionId = scope === 'collection' ? id : null;
    const pending = { revalidateOnAbort: false };
    current.pending = pending;
    const request = ++current.request;
    try {
      await load(async () => {
        // A confirmed write invalidates list membership. Retry the read, never the write.
        for (;;) {
          const generation = current.generation;
          const revision = records.beginRead();
          const existing = cache.current.get(key);
          try {
            const filter = scope === 'category' ? { categoryId: id, includeDescendants: true } : { collectionId: id };
            const result = await gateway.getAll({ ...filter, etag: existing?.etag ?? undefined }, options);
            options?.signal?.throwIfAborted();
            if (!current.mounted || request !== current.request) return [];
            if (generation !== current.generation) continue;
            if (result.notModified && !existing) throw new Error('Received unchanged items without a cached response');
            const next = result.notModified ? existing! : result;
            cache.current.set(key, next);
            if (!result.notModified) records.accept(next.items.map(item => [item.id!, item]), revision);
            return next.items;
          } catch (error) {
            if (current.mounted && request === current.request && !options?.signal?.aborted && generation !== current.generation) continue;
            throw error;
          }
        }
      }, options, () => setLoadedItemsCollectionId(collectionId));
    } finally {
      if (request === current.request) {
        current.pending = null;
        // A cancelled refresh cannot satisfy a write that invalidated its read.
        if (pending.revalidateOnAbort && options?.signal?.aborted && !signal?.aborted) {
          void readList(list, { signal });
        }
      }
    }
  }, [gateway, records, load]);

  const openList = useCallback(async (scope: ListScope, id: number, options?: ResourceLoadOptions) => {
    const current = lifetime.current;
    if (!current.mounted) return;
    const key = `${scope}:${id}`;
    const cached = cache.current.get(key);
    if (cached || current.active?.key !== key) {
      setData(cached?.items ?? []);
      setLoadedItemsCollectionId(cached && scope === 'collection' ? id : null);
    }
    const list = { scope, id, key, signal: options?.signal };
    current.active = list;
    await readList(list, options);
  }, [readList, setData]);

  const refreshList = useCallback(async (options: ResourceLoadOptions) => {
    const list = lifetime.current.active;
    if (!list) return;
    const routeSignal = list.signal;
    if (!routeSignal) return readList(list, options);
    const signal = options.signal ? AbortSignal.any([routeSignal, options.signal]) : routeSignal;
    await readList(list, { ...options, signal });
  }, [readList]);

  const invalidate = useCallback((revalidate: boolean) => {
    const current = lifetime.current;
    if (!current.mounted) return;
    clearCache();
    current.generation++;
    const active = current.active;
    if (revalidate && active && !active.signal?.aborted) {
      if (current.pending) current.pending.revalidateOnAbort = true;
      else void readList(active, { signal: active.signal });
    }
  }, [clearCache, readList]);

  const loadCategory = useCallback((id: number, options?: ResourceLoadOptions) => openList('category', id, options), [openList]);
  const loadCollection = useCallback((id: number, options?: ResourceLoadOptions) => openList('collection', id, options), [openList]);

  return { items: resource.data, itemsLoading: resource.loading, itemsError: resource.error, loadedItemsCollectionId,
    loadCategory, loadCollection, refreshList, invalidate, clearCache };
}
