import { useEffect } from 'react';

export type WorkspacePanel = 'tasks' | 'topology' | 'terminal';

export function WorkspaceTabs({ active, onChange, onBack }: {
  active: WorkspacePanel; onChange: (panel: WorkspacePanel) => void; onBack?: () => void;
}) {
  useEffect(() => {
    const viewport = window.visualViewport;
    if (!viewport) return;
    const sync = () => document.documentElement.style.setProperty('--workspace-viewport', `${viewport.height}px`);
    sync();
    viewport.addEventListener('resize', sync);
    return () => {
      viewport.removeEventListener('resize', sync);
      document.documentElement.style.removeProperty('--workspace-viewport');
    };
  }, []);
  return (
    <div className="workspace-tabs" role="group" aria-label="Lab panels">
      {onBack && <button className="btn" aria-label="Back to sandboxes" onClick={onBack}>←</button>}
      {(['tasks', 'topology', 'terminal'] as const).map((panel) => (
        <button className="btn" key={panel} aria-pressed={active === panel} onClick={() => onChange(panel)}>
          {panel === 'tasks' ? (onBack ? 'Tools' : 'Tasks') : panel === 'topology' ? 'Topology' : 'Terminal'}
        </button>
      ))}
    </div>
  );
}
