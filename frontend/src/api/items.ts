/**
 * Items API
 */
import { api, type RequestOptions } from './client';
import type { Item } from '../utils/types';

export interface GetItemsOptions {
  collectionId?: number;
  categoryId?: number;
  includeDescendants?: boolean;
  etag?: string;
}

export interface GetItemsResult {
  items: Item[];
  etag: string | null;
  notModified: boolean;
}

export const itemsApi = {
  async getAll(options: GetItemsOptions = {}, requestOptions?: RequestOptions): Promise<GetItemsResult> {
    const params = new URLSearchParams();
    if (options.categoryId !== undefined) {
      params.set('categoryId', options.categoryId.toString());
    }
    if (options.includeDescendants) {
      params.set('includeDescendants', 'true');
    }

    const queryString = params.toString();
    const path = options.collectionId === undefined ? '/items' : `/collections/${options.collectionId}/items`;
    const endpoint = queryString ? `${path}?${queryString}` : path;

    const headers: globalThis.HeadersInit = {};
    if (options.etag) {
      headers['If-None-Match'] = options.etag;
    }

    const response = await api.get<Response>(endpoint, { ...requestOptions, headers, skipJsonParse: true });
    
    // Handle 304 Not Modified - ApiClient returns undefined for 304
    if (!response) {
      return { items: [], etag: null, notModified: true };
    }

    const items: Item[] = await response.json();
    const etag = response.headers.get('ETag');
    return { items, etag, notModified: false };
  },

  getById(id: number, options?: RequestOptions): Promise<Item> {
    return api.get<Item>(`/items/${id}`, options);
  },

  create(item: Item): Promise<Item> {
    return api.post<Item>('/items', item);
  },

  update(id: number, item: Item): Promise<Item> {
    return api.put<Item>(`/items/${id}`, item);
  },

  move(id: number, categoryId: number | null): Promise<Item> {
    return api.put<Item>(`/items/${id}/category`, { categoryId });
  },

  delete(id: number): Promise<void> {
    return api.delete(`/items/${id}`);
  },

  recordView(id: number): Promise<void> {
    return api.post(`/items/${id}/view`);
  },
};
