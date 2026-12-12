import React, { useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { AnalyzePage } from "./pages/AnalyzePage";
import { DashboardPage } from "./pages/DashboardPage";
import { SandboxPage } from "./pages/SandboxPage";
import { ThreadsPage } from "./pages/ThreadsPage";

export const App: React.FC = () => {
  const [apiMode, setApiMode] = useState<"live" | "mock">("mock");

  return (
    <BrowserRouter>
      <Layout apiMode={apiMode}>
        <Routes>
          <Route path="/" element={<Navigate to="/threads" replace />} />
          <Route
            path="/threads"
            element={<ThreadsPage onModeChange={setApiMode} />}
          />
          <Route
            path="/analyze"
            element={<AnalyzePage onModeChange={setApiMode} />}
          />
          <Route path="/sandbox" element={<SandboxPage />} />
          <Route
            path="/dashboard"
            element={<DashboardPage onModeChange={setApiMode} />}
          />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
};

export default App;
