import { useCallback, useEffect, useRef, useState } from 'react';
import type { Item } from '../../utils/types';
import type { ItemGateway } from '../contracts';
import { LruCache } from '../shared/LruCache';
import { useAsyncResource, type ResourceLoadOptions } from '../shared/useAsyncResource';
import type { ItemRecords } from './ItemRecords';

interface CachedItems { items: Item[]; etag: string | null }
type ListScope = 'category' | 'collection';

/** Category membership comes from list reads; individual records never add list members. */
export function useCategoryItems(gateway: Pick<ItemGateway, 'getAll'>, records: ItemRecords) {
  const resource = useAsyncResource<Item[]>([], 'Failed to fetch items');
  const { setData, load } = resource;
  const [loadedItemsCollectionId, setLoadedItemsCollectionId] = useState<number | null>(null);
  const cache = useRef(new LruCache<string, CachedItems>(20));
  const lifetime = useRef({ mounted: true, request: 0, generation: 0, pending: false,
    active: null as { scope: ListScope; id: number; key: string; options?: ResourceLoadOptions } | null });

  useEffect(() => {
    const current = lifetime.current;
    current.mounted = true;
    return () => { current.mounted = false; current.request++; };
  }, []);

  const clearCache = useCallback(() => { cache.current.clear(); }, []);

  const loadList = useCallback(async (scope: ListScope, id: number, options?: ResourceLoadOptions) => {
    const current = lifetime.current;
    if (!current.mounted) return;
    const key = `${scope}:${id}`;
    const collectionId = scope === 'collection' ? id : null;
    const cached = cache.current.get(key);
    if (cached || current.active?.key !== key) {
      setData(cached?.items ?? []);
      setLoadedItemsCollectionId(cached ? collectionId : null);
    }
    current.active = { scope, id, key, options };
    current.pending = true;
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
      if (request === current.request) current.pending = false;
    }
  }, [gateway, records, load, setData]);

  const invalidate = useCallback((revalidate: boolean) => {
    const current = lifetime.current;
    if (!current.mounted) return;
    clearCache();
    current.generation++;
    const active = current.active;
    if (revalidate && active && !current.pending && !active.options?.signal?.aborted) {
      void loadList(active.scope, active.id, { signal: active.options?.signal });
    }
  }, [clearCache, loadList]);

  const loadCategory = useCallback((id: number, options?: ResourceLoadOptions) => loadList('category', id, options), [loadList]);
  const loadCollection = useCallback((id: number, options?: ResourceLoadOptions) => loadList('collection', id, options), [loadList]);

  return { items: resource.data, itemsLoading: resource.loading, itemsError: resource.error, loadedItemsCollectionId,
    loadCategory, loadCollection, invalidate, clearCache };
}
