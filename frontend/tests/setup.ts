import '@testing-library/jest-dom';
import { vi } from 'vitest';

// Keep existing workflow tests' confirmation decisions at the hook boundary.
// Dialog integration tests use the real provider and interact with its controls.
vi.mock('../src/contexts/useConfirmation', async importOriginal => ({
  ...await importOriginal<typeof import('../src/contexts/useConfirmation')>(),
  useConfirmation: () => mockConfirmation,
}));

function mockConfirmation(message: string) {
  return Promise.resolve(window.confirm(message));
}

// Polyfill for window.matchMedia in jsdom
Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }),
});

// Polyfill for HTMLDialogElement in jsdom
HTMLDialogElement.prototype.showModal = function() {
  this.setAttribute('open', '');
};

HTMLDialogElement.prototype.close = function() {
  this.removeAttribute('open');
};

