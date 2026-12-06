import { useConfirmation } from '../../contexts/useConfirmation';
import { useCallback, useState } from 'react';
import { useEditorStatus, type EditorStatus, type EditorStatusListener } from '../../data/shared/useEditorStatus';
import PropertyEditor from './PropertyEditor';
import ImageEditor from '../common/ImageEditor';
import CategorySelector from '../category/CategorySelector';
import type { Item, Category, ItemProperty, Collection } from '../../utils/types';
import { UserFlag } from '../../utils/types';
import { createEmptyItem } from '../../utils/itemUtils';
import { createItemDraft, itemFromDraft, sameItemDraft, type ItemDraft } from '../../data/items/itemDraft';
import { useAsyncAction } from '../../utils/useAsyncAction';
import { ContentState } from '../common/ContentState';
import { ModalDialog } from '../common/ModalDialog';
import '../../styles/components/ItemEditor.css';

interface ItemEditorProps {
  item: Item | null;
  categories: Category[];
  collection: Collection | null;
  onSave: (item: Item) => void | Promise<void>;
  onCancel: () => void;
  onDelete?: ((id: number) => void | Promise<void>) | null;
  initialProperties?: ItemProperty[];
  onStatusChange?: EditorStatusListener;
  inline?: boolean;
}

function ItemEditor(props: ItemEditorProps) {
  if (!props.item && !props.collection) return <ContentState kind="error" title="Choose a collection before adding an item" />;
  return <ItemEditorForm {...props} />;
}

function ItemEditorForm({
  item,
  categories,
  collection,
  onSave,
  onCancel,
  onDelete,
  initialProperties,
  onStatusChange,
  inline = false,
}: ItemEditorProps) {
  const ask = useConfirmation();
  const [original] = useState<ItemDraft>(() => createItemDraft(item ?? {
      ...createEmptyItem(null, collection!.collectionId, collection!.workspaceId),
      properties: initialProperties ?? [],
  }));
  const [formData, setFormData] = useState(original);
  const [confirmingDelete, setConfirmingDelete] = useState(false);

  const isNew = formData.id === null;
  const action = useAsyncAction();
  const [imagesPending, setImagesPending] = useState(false);
  const reportImages = useCallback((status: EditorStatus) => setImagesPending(status.pending), []);
  const pending = action.pending || imagesPending;
  const dirty = !sameItemDraft(original, formData);
  useEditorStatus(dirty, pending, onStatusChange);

  async function handleCancel() {
    if (pending || (dirty && !await ask('You have unsaved changes. Discard them?'))) return;
    onCancel();
  }

  function handleFieldChange<K extends keyof ItemDraft>(field: K, value: ItemDraft[K]) {
    setFormData((prev) => ({ ...prev, [field]: value }));
  }

  function handleDelete() {
    setConfirmingDelete(false);
    void action.run(() => onDelete!(formData.id!), 'Unable to delete item');
  }

  const classification = <CategorySelector
    categories={categories}
    selectedCategoryId={formData.categoryId}
    onChange={(categoryId) => handleFieldChange('categoryId', categoryId)}
  />;
  const properties = <PropertyEditor
    properties={formData.properties}
    onChange={(props) => handleFieldChange('properties', props)}
    actionAtTop={inline}
  />;
  const nameField = <div className="detail__field">
    <label htmlFor="item-name" className="detail__label">Name</label>
    <input id="item-name" type="text" className="detail__input" value={formData.name}
      onChange={(e) => handleFieldChange('name', e.target.value)} placeholder="Item name" required autoComplete="off" />
  </div>;

  return (
    <section className={inline ? 'detail detail--editing detail--inline' : 'detail detail--editing'}>
      <form className="detail__form" aria-busy={pending} onSubmit={(e) => {
        e.preventDefault();
        if (!pending && formData.name.trim()) void action.run(() => onSave(itemFromDraft(formData)), 'Unable to save item');
      }}>
        {action.error && <ContentState kind="error" title="Unable to complete this action">{action.error}</ContentState>}
        <fieldset className="item-editor__fields" disabled={pending} inert={pending} aria-label="Item details">
        <div className="detail__header">
          <h2 className="detail__title">
            {isNew ? 'Add New Item' : `Edit: ${item!.name}`}
          </h2>
        </div>

        {inline ? <div className="item-editor__basics">
          {nameField}{classification}
          {!isNew && <p className="item-editor__visibility">Visibility · {item!.effectiveIsPublic ? 'Public' : 'Private'}</p>}
        </div> : nameField}
        {inline && properties}

        <div className="item-editor__description-fields">
          <div className="detail__field">
            <label htmlFor="item-summary" className="detail__label">Summary</label>
            <input
              id="item-summary"
              type="text"
              className="detail__input"
              value={formData.summary}
              onChange={(e) => handleFieldChange('summary', e.target.value)}
              placeholder="Brief summary"
            />
          </div>
          <div className="detail__field">
            <label htmlFor="item-description" className="detail__label">Description</label>
            <textarea
              id="item-description"
              className="detail__textarea"
              value={formData.description}
              onChange={(e) => handleFieldChange('description', e.target.value)}
              placeholder="Full description"
              rows={4}
            />
          </div>
        </div>

        {!inline && classification}
        {!inline && properties}

        <ImageEditor
          images={formData.images}
          onChange={update => setFormData(current => ({ ...current, images: update(current.images) }))}
          onStatusChange={reportImages}
        />

        <fieldset className="detail__fieldset">
          <legend className="detail__legend">My Relationship to This Item</legend>
          <div className="detail__radioGroup">
            <label className="detail__radioLabel">
              <input
                type="radio"
                name="userFlag"
                className="detail__radioInput"
                checked={formData.userFlag === UserFlag.Have}
                onChange={() => handleFieldChange('userFlag', UserFlag.Have)}
              />
              <span className="detail__radioText">I Have This</span>
            </label>
            <label className="detail__radioLabel">
              <input
                type="radio"
                name="userFlag"
                className="detail__radioInput"
                checked={formData.userFlag === UserFlag.Want}
                onChange={() => handleFieldChange('userFlag', UserFlag.Want)}
              />
              <span className="detail__radioText">I Want This</span>
            </label>
            <label className="detail__radioLabel">
              <input
                type="radio"
                name="userFlag"
                className="detail__radioInput"
                checked={formData.userFlag === UserFlag.TradeOrSell}
                onChange={() => handleFieldChange('userFlag', UserFlag.TradeOrSell)}
              />
              <span className="detail__radioText">For Trade/Sale</span>
            </label>
          </div>
        </fieldset>

        <div className="detail__actions">
          {!isNew && onDelete && (
            <button
              type="button"
              className="detail__btn detail__btn--danger"
              onClick={() => setConfirmingDelete(true)}
            >
              Delete
            </button>
          )}
          <div className="item-editor__submit-actions">
            <button
              type="button"
              className="detail__btn detail__btn--secondary"
              onClick={handleCancel}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="detail__btn detail__btn--primary"
              disabled={!formData.name.trim()}
            >
              {isNew ? 'Create Item' : 'Save Changes'}
            </button>
          </div>
        </div>
        </fieldset>
      </form>
      {confirmingDelete && <ModalDialog label="Delete Item" onClose={() => setConfirmingDelete(false)}>
        <div className="modal">
          <div className="modal__header"><h2 className="modal__title">Delete Item</h2></div>
          <div className="modal__body"><p>Delete “{item!.name}”? This action cannot be undone.</p></div>
          <div className="modal__footer">
            <button type="button" className="modal__button modal__button--secondary"
              onClick={() => setConfirmingDelete(false)}>Cancel</button>
            <button type="button" className="modal__button modal__button--danger" onClick={handleDelete}>Delete</button>
          </div>
        </div>
      </ModalDialog>}
    </section>
  );
}

export default ItemEditor;

