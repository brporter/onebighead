import { Navigate, useLocation, useParams } from 'react-router-dom';

export default function CollectionRedirect() {
  const { collectionId, categoryId, itemId } = useParams();
  const { search, hash } = useLocation();
  const params = new URLSearchParams(search);

  if (categoryId !== undefined) params.set('category', categoryId);
  if (itemId !== undefined) params.set('item', itemId);
  const initialCategory = params.get('categoryId');
  if (itemId === 'new' && initialCategory !== null) {
    params.set('category', initialCategory);
    params.delete('categoryId');
  }

  return <Navigate replace to={{ pathname: `/collections/${encodeURIComponent(collectionId!)}/manage`, search: params.toString(), hash }} />;
}
