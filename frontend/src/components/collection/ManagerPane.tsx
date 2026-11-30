import { useId, useRef, type ReactNode } from 'react';

interface Props {
  name: string;
  collapsed: boolean;
  onToggle: () => void;
  className: string;
  children: ReactNode;
}

export function ManagerPane({ name, collapsed, onToggle, className, children }: Props) {
  const bodyId = useId();
  const restore = useRef(false);

  function toggle() {
    restore.current = true;
    onToggle();
  }

  function focus(button: HTMLButtonElement | null) {
    if (button && restore.current) {
      restore.current = false;
      button.focus();
    }
  }

  return <aside className={className} aria-label={name}>
    {collapsed ? <button type="button" ref={focus}
      className="collection-manager__pane-open" aria-controls={bodyId} aria-expanded={false} onClick={toggle}>{name}</button> : null}
    <div className="collection-manager__pane-body" id={bodyId} hidden={collapsed}>
      {!collapsed && <button type="button" ref={focus}
        className="btn btn--ghost collection-manager__icon collection-manager__pane-close" aria-label={`Collapse ${name.toLowerCase()}`}
        aria-controls={bodyId} aria-expanded onClick={toggle}>×</button>}
      {children}
    </div>
  </aside>;
}
