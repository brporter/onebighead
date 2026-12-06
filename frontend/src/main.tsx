import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { RouterProvider } from 'react-router-dom';
import './styles/index.css';
import { router } from './router';
import { WorkspaceSession } from './contexts/WorkspaceSession';
import { UserProvider } from './contexts/UserContext';
import { ToastProvider } from './contexts/ToastContext';
import { PublishProvider } from './contexts/PublishContext';
import { ToastContainer } from './components/common';
import { PublishApp } from './components/common/PublishApp';
import { ConfirmationProvider } from './contexts/ConfirmationProvider';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <UserProvider>
      <WorkspaceSession navigate={router.navigate}>
        <ToastProvider>
          <PublishProvider>
            <ConfirmationProvider><RouterProvider router={router} /></ConfirmationProvider>
            <PublishApp />
            <ToastContainer />
          </PublishProvider>
        </ToastProvider>
      </WorkspaceSession>
    </UserProvider>
  </StrictMode>,
);


