import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Routes, Route } from 'react-router-dom';
import CollectionView from '../../src/views/CollectionView';
import { useCollectionsData as useDataHook } from '../../src/contexts/useData';
import type { Collection } from '../../src/utils/types';
import { Visibility } from '../../src/utils/types';
import { createMockDataContextValue } from '../testUtils/factories';

const useData = useDataHook as () => import('../testUtils/dataTypes').DataContextValue;

vi.mock('../../src/contexts/useData', async () => {
  const { mockDataHooks } = await import('../testUtils/mockDataHooks');
  return mockDataHooks({
  useData: vi.fn(),
});
});

const mockNavigate = vi.fn();
vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual('react-router-dom');
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

function renderWithRouter() {
  return render(
    <MemoryRouter initialEntries={['/collections']}>
      <Routes>
        <Route path="/collections" element={<CollectionView />} />
      </Routes>
    </MemoryRouter>
  );
}

describe('CollectionView', () => {
  const mockCollections: Collection[] = [
    { collectionId: 1, workspaceId: 1, name: 'Collection One', description: 'First collection', heroImageUrl: null, slug: 'one', visibility: Visibility.Private, effectiveIsPublic: false },
    { collectionId: 2, workspaceId: 1, name: 'Collection Two', description: 'Second collection', heroImageUrl: null, slug: 'two', visibility: Visibility.Private, effectiveIsPublic: false },
  ];

  const mockDataContext = {
    collections: mockCollections,
    collectionsLoading: false,
    collectionsError: null,
    loadCollections: vi.fn(),
  };

  beforeEach(() => {
    vi.clearAllMocks();
    (useData as ReturnType<typeof vi.fn>).mockReturnValue(mockDataContext);
  });

  it('should load collections on mount', () => {
    renderWithRouter();

    expect(mockDataContext.loadCollections).toHaveBeenCalled();
  });

  it('should show loading state while collections are loading', () => {
    (useData as ReturnType<typeof vi.fn>).mockReturnValue({
      ...mockDataContext,
      collectionsLoading: true,
      collections: [],
    });

    renderWithRouter();

    expect(screen.getByText('Loading collections...')).toBeInTheDocument();
  });

  it('should show message when no collections found', () => {
    (useData as ReturnType<typeof vi.fn>).mockReturnValue({
      ...mockDataContext,
      collections: [],
    });

    renderWithRouter();

    expect(screen.getByText('Redirecting to setup...')).toBeInTheDocument();
  });

  it('should render collection list', () => {
    renderWithRouter();

    expect(screen.getByText('Collection One')).toBeInTheDocument();
    expect(screen.getByText('Collection Two')).toBeInTheDocument();
  });

  it.each([0, 1, 2])('keeps a failed load visible without redirecting when %s collections are cached', async count => {
    vi.mocked(useData).mockReturnValue(createMockDataContextValue({ ...mockDataContext, collections: mockCollections.slice(0, count),
      collectionsError: 'Unable to reach the workspace' }));
    renderWithRouter();
    expect(screen.getByRole('alert')).toHaveTextContent('Unable to load collections');
    expect(screen.getByRole('alert')).toHaveTextContent('Unable to reach the workspace');
    expect(mockNavigate).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(mockDataContext.loadCollections).toHaveBeenCalledTimes(2);
  });

  it('should navigate to collection when clicked', async () => {
    const user = userEvent.setup();
    renderWithRouter();

    await user.click(screen.getByText('Collection One'));

    expect(mockNavigate).toHaveBeenCalledWith('/collections/1/manage');
  });

  it('should auto-navigate when only one collection exists', async () => {
    (useData as ReturnType<typeof vi.fn>).mockReturnValue({
      ...mockDataContext,
      collections: [mockCollections[0]],
    });

    renderWithRouter();

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/collections/1/manage', { replace: true });
    });
  });

  describe('snapshots', () => {
    it('should match snapshot with collections', () => {
      const { container } = renderWithRouter();
      expect(container).toMatchSnapshot();
    });
  });
});
