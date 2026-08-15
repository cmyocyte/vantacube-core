import React from 'react';
import ReactDOM from 'react-dom/client';
import { Homepage } from './components/pages/Homepage';
import './index.css';

function LandingApp() {
  return (
    <div className="min-h-screen bg-t-bg">
      <Homepage onLaunchApp={() => window.open('https://t.me/BACON_BURG', '_blank')} />
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <LandingApp />
  </React.StrictMode>
);
