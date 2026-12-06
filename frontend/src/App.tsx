import { lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { ThemeProvider } from '@/context/ThemeContext';

const LandingPage = lazy(() => import('@/pages/LandingPage').then((m) => ({ default: m.LandingPage })));
const ConsoleShell = lazy(() => import('@/components/console/ConsoleShell').then((m) => ({ default: m.ConsoleShell })));

export function App() {
  return (
    <ThemeProvider>
      <BrowserRouter>
        <Suspense
          fallback={
            <div className="min-h-screen bg-[var(--bg-base)] flex items-center justify-center font-mono text-xs text-[var(--text-muted)]">
              Loading Modbus IDS Telemetry...
            </div>
          }
        >
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/console/*" element={<ConsoleShell />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </ThemeProvider>
  );
}

export default App;
