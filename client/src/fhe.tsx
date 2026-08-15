import React from 'react';
import ReactDOM from 'react-dom/client';
import { WhatIsFHE } from './components/pages/WhatIsFHE';
import './index.css';

function FHEApp() {
  return (
    <div className="min-h-screen bg-t-bg">
      <WhatIsFHE />
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <FHEApp />
  </React.StrictMode>
);
