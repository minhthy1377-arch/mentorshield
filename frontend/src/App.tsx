import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { AnalyzePage } from "./pages/AnalyzePage";
import { ThreadsPage } from "./pages/ThreadsPage";

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<Navigate to="/threads" replace />} />
          <Route path="/threads" element={<ThreadsPage />} />
          <Route path="/analyze" element={<AnalyzePage />} />
          <Route path="*" element={<Navigate to="/threads" replace />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
};

export default App;
