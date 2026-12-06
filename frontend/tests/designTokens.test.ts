import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';

// Vitest can replace CSS imports with empty modules, including ?raw imports.
const styles = Object.fromEntries(Object.keys(import.meta.glob('../src/**/*.css')).map(path =>
  [path, readFileSync(new URL(path, import.meta.url), 'utf8')]));
const components = import.meta.glob('../src/components/**/*.tsx', { query: '?raw', import: 'default', eager: true });
const palettePath = '../../backend/src/backend/wwwroot/css/palette.css';
const layoutPath = '../../backend/src/backend/Pages/Shared/_Layout.cshtml';
const palette = readFileSync(new URL(palettePath, import.meta.url), 'utf8');

describe('design system', () => {
  it('shares the primary action palette and gives category creation the width of category navigation', () => {
    const app = styles['../src/styles/App.css'];
    expect(app).toMatch(/\.btn--primary,\s*\.detail__btn--primary \{[^}]*background: var\(--color-primary\);[^}]*color: var\(--color-primary-text\);[^}]*border-color: var\(--color-primary\);/);
    expect(app).toMatch(/\.btn--primary:hover:not\(:disabled\),\s*\.detail__btn--primary:hover:not\(:disabled\) \{[^}]*background: var\(--color-primary-hover\);[^}]*border-color: var\(--color-primary-hover\);/);
    const manager = styles['../src/styles/components/CollectionManager.css'];
    expect(manager).toMatch(/\.collection-manager__category-add,\s*\.collection-manager__category-name,[^{]+\{\s*width: 100%;/);
  });

  it('uses the selected River Slate palette in the React app and server-rendered pages', () => {
    expect(styles['../src/styles/index.css']).toContain(`@import '../${palettePath}';`);
    const layout = readFileSync(new URL(layoutPath, import.meta.url), 'utf8');
    expect(layout).toContain('href="~/css/palette.css"');
    expect(layout.indexOf('~/css/palette.css')).toBeLessThan(layout.indexOf('~/css/site.css'));
    for (const [token, color] of Object.entries({
      bg: '#eef2f6',
      'surface-alt': '#f4f7fa',
      'border-strong': '#818c9a',
      text: '#17283a',
      'text-muted': '#536174',
      primary: '#235b84',
      'primary-hover': '#17466b',
      'primary-subtle': '#deedf8',
      'success-bg': '#e7f2e9',
      'danger-bg': '#faeeec',
    })) {
      expect(palette).toContain(`--color-${token}: ${color};`);
    }
    for (const name of ['App', 'components/PublicLayout']) {
      expect(styles[`../src/styles/${name}.css`]).toContain('background: var(--color-chrome)');
    }
    const status = styles['../src/styles/components/publish.css'];
    expect(status).toContain('background: var(--color-success-bg)');
    expect(status).toContain('color: var(--color-danger)');
  });

  it('shares gutters, panel spacing, and a keyboard focus ring across app surfaces', () => {
    const base = styles['../src/styles/index.css'];
    expect(base).toContain(':focus-visible {\n  outline: var(--focus-ring);');
    expect(base).toContain('@media (pointer: coarse), (max-width: 640px)');
    for (const name of ['App', 'components/CollectionManager', 'components/CollectionLayout', 'components/PublicLayout', 'components/AdminPanel']) {
      expect(styles[`../src/styles/${name}.css`]).toContain('var(--page-gutter)');
    }
    for (const name of ['SettingsView', 'components/CollectionManager', 'components/CollectionEditor', 'components/ModalDialog']) {
      expect(styles[`../src/styles/${name}.css`]).toContain('var(--panel-padding)');
    }
  });

  it('keeps manager selection and compact controls local to their panes', () => {
    const css = styles['../src/styles/components/CollectionManager.css'];
    expect(css).toContain('.collection-manager__category-name[aria-current="true"]');
    expect(css).toMatch(/@media \(max-width: 640px\) \{\s*\.collection-manager__category-pane :is\(\.collection-manager__pane-body, \.collection-manager__pane-open\) \{\s*position: relative;\s*top: auto;/);
    expect(css).toMatch(/\.collection-manager__category-row \.drag-handle \{\s*touch-action: none;/);
    expect(css).not.toMatch(/\.collection-manager button/);
    expect(components['../src/components/collection/ManagerInventory.tsx']).toContain('modal__button modal__button--primary');
  });

  it('shares the collection panel inset, title styling, and control height across inventory and item views', () => {
    const css = styles['../src/styles/components/CollectionManager.css'];
    const main = css.match(/^\.collection-manager__main \{([^}]+)\}/m)?.[1];
    expect(main).toContain('--control-height: 2.75rem;');
    expect(main).toContain('padding: var(--panel-padding);');
    expect(css.match(/^\.collection-manager__editor \{([^}]+)\}/m)?.[1]).not.toMatch(/padding|border/);
    expect(css.match(/^\.collection-manager__main \.detail--inline \{([^}]+)\}/m)?.[1]).toMatch(/padding: 0;\s*border: 0;/);
    expect(css).toMatch(/\.collection-manager__inventory > \.collection-manager__pane-heading,\s*\.template-selector__header, \.detail--inline \.detail__header\) \{[^}]*min-height: var\(--control-height\);[^}]*padding: 0;[^}]*border: 0;/);
    expect(css).toMatch(/\.collection-manager__inventory h2, \.template-selector__title, \.detail--inline \.detail__title\) \{[^}]*font-family: inherit;[^}]*font-size: 1\.35rem;/);
    expect(css).toMatch(/\.collection-manager__editor \.template-selector__body \{[^}]*padding: 0;/);
    expect(css).toMatch(/\.template-selector__group, \.template-selector__item\) \{\s*min-height: var\(--control-height\);/);
    expect(css).toMatch(/\.collection-manager__table, \.collection-manager__phone-items button,\s*\.template-selector__item,[^}]+\.imageEditor, \.detail__fieldset\) \{\s*border: 1px solid var\(--color-border\);\s*border-radius: var\(--radius-md\);/);
  });

  it('gives gallery, support, and account controls one height and keeps the header responsive', () => {
    const app = styles['../src/styles/App.css'];
    const shared = app.match(/\.site-header__actions :is\(\.gallery-link, \.support-link, \.userButton\) \{([^}]+)\}/)?.[1];
    expect(app).toContain('--header-action-size: max(2.75rem, var(--control-height));');
    expect(shared).toContain('block-size: var(--header-action-size);');
    expect(shared).toContain('padding-block: 0;');
    expect(shared).toContain('align-items: center;');
    expect(shared).toContain('background: var(--header-nav-bg-muted);');
    expect(app).toMatch(/\.site-header__actions :is\(\.support-link--icon, \.userButton--icon\) \{\s*inline-size: var\(--header-action-size\);/);
    expect(app).toMatch(/\.site-header__actions \{\s*order: 2;\s*flex-basis: 100%;\s*flex-wrap: wrap;/);
    for (const name of ['UserButton', 'Support']) {
      expect(styles[`../src/styles/${name}.css`]).not.toMatch(/(?:min-)?height:\s*(?:44px|var\(--control-height\))/);
    }
  });

  it('gives deletion counts enough room for complete labels in narrow dialogs', () => {
    const css = styles['../src/styles/components/DeletionStatsGrid.css'];
    expect(css).toContain('grid-template-columns: repeat(auto-fit, minmax(min(100%, 8rem), 1fr))');
    expect(css).not.toContain('minmax(80px, 1fr)');
  });
  it('keeps theme choices and previews self-contained, readable, and responsive', () => {
    const card = styles['../src/styles/components/ThemeCard.css'];
    const preview = styles['../src/styles/components/ThemePreview.css'];
    for (const name of ['ThemeCard', 'ThemePreview']) {
      expect(components[`../src/components/collection/${name}.tsx`]).toContain(`import '../../styles/components/${name}.css'`);
    }
    for (const css of [card, preview]) {
      expect(css).toContain('min-width: 0');
      expect(css).toContain('overflow-wrap: anywhere');
    }
    expect(card).toContain('min-height: 44px');
    expect(card).toContain(':focus-visible');
    expect(card).toContain('prefers-reduced-motion: reduce');
    expect(preview).toContain('flex-wrap: wrap');
    expect(preview).toContain('@media (max-width: 520px)');
    expect(styles['../src/styles/App.css']).not.toMatch(/\.themeCard|\.themePreview/);
  });
  it('keeps category navigation targets usable and selection borders from shifting content', () => {
    const css = styles['../src/components/category/CategoryNav.css'];
    expect(css).toContain('min-height: 44px');
    expect(css).toContain('min-width: 44px');
    expect(css).toContain('min-width: 0');
    expect(css).toContain('overflow-wrap: anywhere');
    expect(css).toContain(':focus-visible');
    expect(css).not.toContain('border-left: 3px');
  });
  it('keeps the category manager in one responsive panel and gives tree controls usable targets', () => {
    const tree = styles['../src/styles/components/CategoryManagerTree.css'];
    const modal = styles['../src/components/category/CategoryManagerModal.css'];
    expect(components['../src/components/category/CategoryManagerTree.tsx']).toContain("import '../../styles/components/CategoryManagerTree.css'");
    for (const css of [tree, modal]) {
      expect(css).toContain('min-height: 44px');
      expect(css).toContain('min-width: 0');
      expect(css).toContain('overflow-wrap: anywhere');
      expect(css).toContain(':focus-visible');
    }
    expect(modal).toContain('90dvh');
    expect(modal).toContain('.modal.categoryManager');
    expect(modal).toContain('grid-column: 1 / -1');
    expect(modal).toContain('.category-manager-form .content-state { min-height: 0;');
    expect(modal).toContain('flex-shrink: 0');
    expect(modal).not.toContain('width: 200%');
    expect(modal).not.toContain('min-width: 300px');
    expect(tree).toContain('touch-action: none');
  });
  it('keeps workspace recovery usable without nested scrolling and fits long names', () => {
    const css = styles['../src/styles/components/WorkspaceRestorationModal.css'];
    expect(components['../src/components/workspace/WorkspaceRestorationModal.tsx']).toContain("import '../../styles/components/WorkspaceRestorationModal.css'");
    expect(css).toContain('width: min(100%, 34rem)');
    expect(css).toContain('min-height: 44px');
    expect(css).toContain('min-width: 0');
    expect(css).toContain('overflow-wrap: anywhere');
    expect(css).toContain('flex-wrap: wrap');
    expect(css).toContain(':focus-within');
    expect(css).toContain(':focus-visible');
    expect(css).not.toContain('max-height: 200px');
  });
  it('keeps the shared workspace wizard responsive and owns its styles', () => {
    const css = styles['../src/styles/components/WorkspaceSetupWizard.css'];
    expect(components['../src/components/wizard/WorkspaceSetupWizard.tsx']).toContain("import '../../styles/components/WorkspaceSetupWizard.css'");
    expect(css).toContain('min-height: 44px');
    expect(css).toContain('flex-wrap: wrap');
    expect(css).toContain('min-width: 0');
    expect(css).toContain('minmax(min(100%, 12rem), 1fr)');
    expect(css).toContain('overflow-wrap: anywhere');
    expect(css).toContain(':focus-visible');
    expect(css).toContain('font: inherit');
    expect(css).toContain('min-height: 0');
    expect(css).toContain('flex-shrink: 0');
    expect(css).toContain('position: sticky');
    expect(css).toContain('@media (max-width: 520px)');
    expect(css).toContain('grid-template-columns: minmax(0, 1fr)');
  });
  it('keeps support controls and conversations flexible without relying on settings or admin page styles', () => {
    const css = styles['../src/styles/components/SupportPanel.css'];
    expect(css).toContain('min-height: 44px');
    expect(css).toContain('flex-wrap: wrap');
    expect(css).toContain('overflow-wrap: anywhere');
    expect(css).toContain('min-width: 0');
    expect(css).toContain(':focus-visible');
    expect(styles['../src/styles/components/AdminSupportSection.css']).toContain('overflow-x: auto');
    expect(styles['../src/styles/components/AdminSupportSection.css']).not.toContain('.systemAdmin__');
    expect(styles['../src/styles/Support.css']).not.toMatch(/\.support-detail|\.support-request-card/);
    for (const component of ['SupportSection', 'SupportRequestList', 'SupportRequestSession', 'SupportConversation', 'SupportPresentation']) {
      expect(components[`../src/components/support/${component}.tsx`]).toContain("import '../../styles/components/SupportPanel.css'");
    }
  });
  it('keeps workspace modal styles local, with usable controls and wrapping gallery URLs', () => {
    const css = styles['../src/styles/components/WorkspaceEditModal.css'];
    expect(components['../src/components/workspace/WorkspaceEditModal.tsx']).toContain("import '../../styles/components/WorkspaceEditModal.css'");
    expect(css).toContain('min-height: 44px');
    expect(css).toContain('min-width: 0');
    expect(css).toContain('flex-wrap: wrap');
    expect(css).toContain('overflow-wrap: anywhere');
    expect(css).not.toMatch(/^\.modal__/m);
  });
  it('keeps collection forms and actions usable at narrow widths', () => {
    expect(components['../src/components/collection/CollectionEditor.tsx']).toContain("import '../../styles/components/CollectionEditor.css'");
    expect(components['../src/components/collection/CollectionSettings.tsx']).toContain("import '../../styles/components/CollectionSettings.css'");
    expect(components['../src/components/collection/CollectionSetupWizard.tsx']).toContain("import '../../styles/components/CollectionSetupWizard.css'");
    expect(styles['../src/styles/components/CollectionEditor.css']).toContain('min-height: 44px');
    expect(styles['../src/styles/components/CollectionEditor.css']).toContain('flex-wrap: wrap');
    expect(styles['../src/styles/components/CollectionSettings.css']).toContain('minmax(min(100%, 20rem), 1fr)');
    expect(styles['../src/styles/components/CollectionSettings.css']).toContain('overflow-wrap: anywhere');
    expect(styles['../src/styles/components/CollectionSetupWizard.css']).toContain('minmax(min(100%, 12rem), 1fr)');
    expect(styles['../src/styles/SettingsView.css']).not.toMatch(/\.settings-form|\.settings-collection/);
  });
  it('keeps dashboard charts readable at narrow widths and honors reduced motion', () => {
    const css = styles['../src/styles/components/DashboardSection.css'];
    expect(css).toContain('minmax(min(100%, 12rem), 1fr)');
    expect(css).toContain('min-width: 0');
    expect(css).toContain('overflow-wrap: anywhere');
    expect(css).toContain('prefers-reduced-motion: reduce');
    expect(css).not.toContain('min-height: 2px');
    expect(styles['../src/styles/SettingsView.css']).not.toContain('.dashboard-chart');
    expect(components['../src/components/settings/DashboardSection.tsx']).toContain("import '../../styles/components/DashboardSection.css'");
    expect(styles['../src/styles/SettingsView.css']).toContain('.app__sidebar.settings-sidebar {\n  display: block;');
    expect(styles['../src/styles/SettingsView.css']).toContain('minmax(min(100%, 9rem), 1fr)');
    expect(styles['../src/styles/SettingsView.css']).toContain('min-height: 44px');
  });
  it('keeps account actions large enough to use and allows actions and feedback to wrap', () => {
    expect(styles['../src/styles/UserButton.css']).toContain('flex-wrap: wrap');
    expect(styles['../src/styles/UserButton.css']).toContain('overflow-wrap: anywhere');
    expect(styles['../src/styles/TermsAcceptance.css']).toContain('min-height: 44px');
    expect(styles['../src/styles/TermsAcceptance.css']).toContain('flex-wrap: wrap');
    expect(styles['../src/styles/components/WorkspaceSettings.css']).toContain('min-height: 44px');
    expect(styles['../src/styles/components/WorkspaceSettings.css']).toContain('flex-wrap: wrap');
    expect(styles['../src/styles/components/WorkspaceSettings.css']).toContain('overflow-wrap: anywhere');
    expect(components['../src/components/workspace/WorkspaceSettings.tsx']).toContain("import '../../styles/components/WorkspaceSettings.css'");
    expect(components['../src/components/workspace/DataExportSection.tsx']).toContain("import '../../styles/components/DataExportSection.css'");
    for (const [component, stylesheet] of [['common/DeletionConfirmationModal', 'DeletionConfirmationModal'], ['common/DeletionStatsGrid', 'DeletionStatsGrid'], ['user/AccountDeletionSection', 'AccountDeletionSection']]) {
      expect(components[`../src/components/${component}.tsx`]).toContain(`import '../../styles/components/${stylesheet}.css'`);
    }
    expect(styles['../src/styles/SettingsView.css']).not.toMatch(/\.deletion-modal|\.deletion-stats-grid|\.settings-workspace-card|\.settings-export-card/);
  });
  it('defines every CSS token used without a fallback', () => {
    const css = [palette, ...Object.values(styles)].join('\n');
    const definitions = new Set([...css.matchAll(/(--[\w-]+)\s*:/g)].map(match => match[1]));
    const missing = Object.entries(styles).flatMap(([path, text]) =>
      [...String(text).matchAll(/var\((--[\w-]+)\)/g)]
        .filter(match => !definitions.has(match[1]))
        .map(match => `${path}: ${match[1]}`));
    expect(missing).toEqual([]);
  });

  it('loads template and modal styles without depending on an image gallery', () => {
    expect(components['../src/components/template/TemplateSelector.tsx']).toContain("import '../../styles/components/TemplateSelector.css'");
    expect(components['../src/components/template/TemplateChecklist.tsx']).toContain("import '../../styles/components/TemplateChecklist.css'");
    expect(components['../src/components/common/ModalDialog.tsx']).toContain("import '../../styles/components/ModalDialog.css'");
    for (const [component, stylesheet] of [['item/PropertyEditor', 'PropertyEditor'], ['common/ImageEditor', 'ImageEditor'], ['common/DragHandle', 'DragHandle'], ['template/TemplateCard', 'TemplateCard'], ['template/TemplateDefinitionForm', 'TemplateDefinitionForm'], ['template/TemplateDraftForm', 'TemplateDefinitionForm'], ['admin/AdminResource', 'AdminPanel'], ['support/AdminSupportSection', 'AdminSupportSection']]) {
      expect(components[`../src/components/${component}.tsx`]).toContain(`import '../../styles/components/${stylesheet}.css'`);
    }
    expect(styles['../src/styles/components/ImageGallery.css']).not.toMatch(/\.templateSelector|\.modal-dialog|\.propertyEditor|\.imageEditor|\.drag-handle/);
  });

  it('lets the inline template picker fill its container and limits scrolling to the modal layout', () => {
    const css = styles['../src/styles/components/TemplateSelector.css'];
    const picker = css.match(/^\.template-selector \{([^}]+)\}/m)?.[1];
    expect(picker).toContain('width: 100%;');
    expect(picker).not.toMatch(/max-(width|height)|overflow/);
    expect(css).toContain('.template-selector__body { padding: var(--space-lg); }');
    expect(css).toMatch(/^\.template-selector-dialog \.template-selector \{ max-width: 38rem; max-height:/m);
    expect(css).toMatch(/^\.template-selector-dialog \.template-selector__body \{[^}]*overflow-y: auto;/m);
  });

  it('keeps administration navigation flexible and wide tables inside scrollable regions', () => {
    expect(styles['../src/styles/SystemAdmin.css']).toContain('.system-admin__navigation');
    expect(styles['../src/styles/SystemAdmin.css']).toContain('flex-wrap: wrap');
    expect(styles['../src/styles/components/AdminPanel.css']).toContain('.admin-panel__table-scroll { overflow-x: auto; max-width: 100%');
    expect(styles['../src/styles/SystemAdmin.css']).not.toContain('.systemAdmin__');
  });

  it('allows template cards and property rows to shrink and stack on narrow screens', () => {
    expect(styles['../src/styles/ItemTemplateEditor.css']).toContain('minmax(min(100%, 20rem), 1fr)');
    expect(styles['../src/styles/components/TemplateDefinitionForm.css']).toContain('grid-template-columns: 32px minmax(0, 1fr) 40px');
    expect(styles['../src/styles/components/TemplateDefinitionForm.css']).toContain('.template-form__legend');
    expect(styles['../src/styles/components/TemplateCard.css']).toContain('overflow-wrap: anywhere');
  });
});


it('keeps support composer and notification styles local with reachable controls and bounded scrolling', () => {
  const modal = styles['../src/styles/components/SupportModal.css'];
  const banner = styles['../src/styles/components/UnreadSupportBanner.css'];
  expect(banner).toContain('color: var(--color-text);');
  expect(modal).toContain('.support-modal__hint { margin: 0; color: var(--color-text-secondary);');
  expect(modal).toContain('max-height: 90dvh');
  expect(modal).toContain('overflow-y: auto');
  expect(modal).toContain('.support-modal__scroll { min-height: 0;');
  expect(modal).toContain('grid-template-columns: repeat(auto-fit, minmax(min(9rem, 100%), 1fr))');
  expect(modal).toContain('flex-shrink: 0');
  for (const css of [modal, banner]) {
    expect(css).toContain('min-height: 44px');
    expect(css).toContain('min-width: 44px');
    expect(css).toContain(':focus-visible');
    expect(css).toContain('overflow-wrap: anywhere');
  }
  expect(styles['../src/styles/Support.css']).not.toMatch(/\.support-modal|\.support-banner/);
  expect(components['../src/components/support/SupportModal.tsx']).toContain("import '../../styles/components/SupportModal.css'");
  expect(components['../src/components/support/UnreadSupportBanner.tsx']).toContain("import '../../styles/components/UnreadSupportBanner.css'");
});


it('keeps team actions reachable and member identities readable on narrow screens', () => {
  const css = styles['../src/styles/components/TeamManagement.css'];
  for (const rule of ['min-height: 44px', 'min-width: 44px', ':focus-visible', 'overflow-wrap: anywhere', 'flex-wrap: wrap', '@media (max-width: 480px)', 'grid-template-columns: minmax(0, 1fr)']) expect(css).toContain(rule);
  expect(css).toContain('grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr)');
  expect(css).not.toContain('max-width: 700px');
  expect(components['../src/components/user/TeamManagement.tsx']).toContain("import '../../styles/components/TeamManagement.css'");
  expect(Object.values(components).join('\n')).not.toContain("styles/UserManagement.css");
});


it('keeps image previews complete and image controls visible, labelled and usable on narrow screens', () => {
  const css = styles['../src/styles/components/ImageEditor.css'];
  for (const rule of ['min-height: 44px', 'min-width: 44px', ':focus-visible', 'overflow-wrap: anywhere', 'minmax(min(100%, 12rem), 1fr)', 'object-fit: contain']) expect(css).toContain(rule);
  expect(css).not.toContain('opacity: 0;');
});


it('aligns item fields and actions to the image controls and stacks mobile actions', () => {
  const css = styles['../src/styles/components/ItemEditor.css'];
  for (const rule of ['.detail__input', '.subcategoryDropdown__select', '.detail__btn', '.propertyEditor__add', 'min-height: max(2.75rem, var(--control-height))', 'min-width: 44px', 'overflow-wrap: anywhere', '@media (max-width: 480px)', 'grid-template-columns: minmax(0, 1fr)', '.detail--editing { padding: var(--space-md); }']) expect(css).toContain(rule);
});

it('gives property rows shrinkable fields, visible focus and reachable mobile controls', () => {
  const css = styles['../src/styles/components/PropertyEditor.css'];
  for (const rule of ['min-height: 44px', 'width: 44px', 'height: 44px', ':focus-visible', 'overflow-wrap: anywhere',
    'repeat(3, minmax(0, 1fr))', '44px minmax(0, 1fr) 44px', 'grid-row: 1 / 4', 'min-width: 0', 'font-size: 1rem']) expect(css).toContain(rule);
  expect(css).toContain('.propertyEditor .drag-handle { width: 44px; height: 44px; }');
});

it('keeps session recovery and workspace choices readable and reachable on narrow screens', () => {
  const feedback = styles['../src/styles/components/SessionChangeFeedback.css'];
  const switcher = styles['../src/components/common/WorkspaceSwitcher.css'];
  for (const css of [feedback, switcher]) {
    for (const rule of ['min-height: 44px', ':focus-visible', 'overflow-wrap: anywhere', 'min-width: 0', 'calc(100vw - 2rem)']) expect(css).toContain(rule);
  }
  expect(feedback).toContain('.modal.session-change');
  expect(feedback).toContain('max-height: 90dvh');
  expect(switcher).toContain('max-height: min(32rem, 60dvh)');
  expect(switcher).toMatch(/\.workspace-switcher__dropdown\s*\{\s*--focus-ring: 2px solid var\(--focus-color\)/);
  expect(styles['../src/styles/App.css']).toMatch(/\.site-header\s*\{[^}]*--focus-ring: 2px solid var\(--color-primary-text\)/);
  expect(switcher).toContain('left: var(--space-md)');
  expect(switcher).toContain('right: var(--space-md)');
  expect(switcher).not.toContain('right: anchor(right)');
  expect(switcher).toContain('overflow-y: auto');
});
