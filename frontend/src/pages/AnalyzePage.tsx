import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Link2, QrCode, ShieldCheck, Upload } from "lucide-react";
import { QrScannerModal } from "../components/QrScannerModal";
import { RateLimitError, analyzeArtifactApi, analyzeUrlApi } from "../services/apiClient";
import type { AnalyzeArtifactResponse, AnalyzeUrlResponse } from "../types/api";

export const AnalyzePage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const threadIdParam = searchParams.get("threadId");

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [artifactResult, setArtifactResult] = useState<AnalyzeArtifactResponse | null>(null);
  const [urlInput, setUrlInput] = useState("");
  const [urlResult, setUrlResult] = useState<AnalyzeUrlResponse | null>(null);
  const [qrOpen, setQrOpen] = useState(false);
  const [loadingArtifact, setLoadingArtifact] = useState(false);
  const [loadingUrl, setLoadingUrl] = useState(false);
  const [rateLimitMsg, setRateLimitMsg] = useState<string | null>(null);

  useEffect(() => {
    const urlParam = searchParams.get("url");
    if (urlParam) {
      setUrlInput(urlParam);
    }
  }, [searchParams]);

  const handleScanFile = async (fileToScan?: File) => {
    const f = fileToScan || selectedFile;
    if (!f) return;
    setRateLimitMsg(null);
    setLoadingArtifact(true);
    try {
      const { data } = await analyzeArtifactApi(f, "pc_web", threadIdParam);
      setArtifactResult(data);
    } catch (e) {
      if (e instanceof RateLimitError) setRateLimitMsg(e.message);
      else throw e;
    } finally {
      setLoadingArtifact(false);
    }
  };

  const handleScanUrl = async (targetUrl?: string) => {
    const u = (targetUrl || urlInput).trim();
    if (!u) return;
    setRateLimitMsg(null);
    setLoadingUrl(true);
    try {
      const { data } = await analyzeUrlApi(u, "pc_web", threadIdParam);
      setUrlResult(data);
    } catch (e) {
      if (e instanceof RateLimitError) {
        setRateLimitMsg(e.message);
        setUrlResult(null);
      } else {
        throw e;
      }
    } finally {
      setLoadingUrl(false);
    }
  };

  const formatVerdictLabel = (verdict: string) => {
    if (verdict === "MALICIOUS") return "NGUY HIỂM";
    if (verdict === "SUSPICIOUS") return "ĐÁNG NGỜ";
    return "AN TOÀN";
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-white sm:text-2xl">
          Trung tâm Soi Công cụ / Link / QR
        </h1>
        <p className="text-xs text-slate-400 sm:text-sm">
          Kiểm định tĩnh tệp cài đặt (.zip, .apk, .js, .py), đường link lạ và mã QR an toàn — không chạy tệp và tự hủy trên RAM ngay sau khi quét.
        </p>
      </div>

      {rateLimitMsg && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-3 text-xs text-amber-200">
          ⏳ {rateLimitMsg}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left: Static File & URL/QR Controls */}
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-5">
          <h2 className="text-sm font-semibold text-white">
            1. Kiểm định tệp Công cụ / Plugin / APK (Không chạy tệp!)
          </h2>
          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/70 p-6 text-center hover:border-sky-500/60">
            <Upload className="mb-2 h-6 w-6 text-sky-400" />
            <span className="text-xs font-medium text-slate-200">
              {selectedFile
                ? `Đã chọn: ${selectedFile.name}`
                : "Kéo thả hoặc chọn .zip / .apk / package.json / .js / .py"}
            </span>
            <span className="mt-1 text-[11px] text-slate-500">
              Giới hạn ≤ 10MB • Xử lý an toàn trên RAM, không lưu tệp gốc
            </span>
            <input
              type="file"
              accept=".zip,.apk,.json,.js,.py,.ps1,.txt"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) {
                  setSelectedFile(f);
                  void handleScanFile(f);
                }
              }}
            />
          </label>

          <div className="flex gap-2">
            <button
              type="button"
              disabled={loadingArtifact}
              onClick={() => {
                const demo = new File(["demo"], "react-pro-plugin.zip", {
                  type: "application/zip",
                });
                setSelectedFile(demo);
                void handleScanFile(demo);
              }}
              className="flex-1 rounded-lg bg-rose-500/15 py-2 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/30 hover:bg-rose-500/25 disabled:opacity-50"
            >
              Test mẫu plugin độc
            </button>
            <button
              type="button"
              disabled={loadingArtifact}
              onClick={() => {
                const clean = new File(["clean"], "clean-ui-helper.zip", {
                  type: "application/zip",
                });
                setSelectedFile(clean);
                void handleScanFile(clean);
              }}
              className="flex-1 rounded-lg bg-emerald-500/15 py-2 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/30 hover:bg-emerald-500/25 disabled:opacity-50"
            >
              Test mẫu sạch
            </button>
          </div>

          <hr className="border-slate-800" />

          <h2 className="text-sm font-semibold text-white">
            2. Soi đường link / OAuth / Quét mã QR an toàn
          </h2>
          <div className="flex gap-2">
            <input
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Dán đường link cần kiểm tra hoặc bấm nút QR..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-sky-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => setQrOpen(true)}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-sky-300 hover:bg-slate-700"
              title="Mở camera quét QR an toàn"
            >
              <QrCode className="h-4 w-4" />
            </button>
          </div>
          <button
            type="button"
            disabled={loadingUrl || !urlInput.trim()}
            onClick={() => void handleScanUrl()}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-sky-600 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            <Link2 className="h-4 w-4" />
            {loadingUrl ? "Đang kiểm tra liên kết..." : "Soi Link / Quyền OAuth"}
          </button>
        </div>

        {/* Right: Scan Results */}
        <div className="space-y-4 lg:col-span-7">
          {artifactResult && (
            <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-base font-bold text-white">
                    Kết quả kiểm tra tệp: {artifactResult.filename}
                  </h3>
                  <p className="font-mono text-[11px] text-slate-400">
                    SHA-256: {artifactResult.sha256.slice(0, 24)}...
                  </p>
                </div>
                <span
                  className={`rounded-full px-3 py-1 text-xs font-bold ${
                    artifactResult.verdict === "MALICIOUS"
                      ? "bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40"
                      : artifactResult.verdict === "SUSPICIOUS"
                        ? "bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40"
                        : "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                  }`}
                >
                  {formatVerdictLabel(artifactResult.verdict)} • Mức rủi ro:{" "}
                  {artifactResult.risk_score}/100
                </span>
              </div>
              <p className="text-xs text-slate-200">{artifactResult.summary}</p>
              {artifactResult.findings.map((f, idx) => (
                <div
                  key={idx}
                  className="rounded-lg border border-rose-500/30 bg-slate-950 p-3 text-xs"
                >
                  <div className="flex items-center justify-between font-mono text-[11px] text-rose-300">
                    <span>
                      {f.file_path}:{f.line}
                    </span>
                    <span>{f.severity}</span>
                  </div>
                  <p className="mt-1 text-slate-200">{f.detail}</p>
                  {f.snippet && (
                    <pre className="mt-1.5 overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-amber-200">
                      {f.snippet}
                    </pre>
                  )}
                </div>
              ))}
              {artifactResult.zero_retention_verified && (
                <div className="flex items-center gap-1.5 text-[11px] text-emerald-400">
                  <ShieldCheck className="h-4 w-4" />
                  Tệp đã được hủy khỏi RAM ngay sau khi kiểm tra xong.
                </div>
              )}
            </div>
          )}

          {urlResult && (
            <div className="space-y-2.5 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-bold text-white">
                  Kiểm tra liên kết ({urlResult.etld_plus_one})
                </span>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                    urlResult.verdict === "SAFE"
                      ? "bg-emerald-500/20 text-emerald-300"
                      : urlResult.verdict === "SUSPICIOUS"
                        ? "bg-amber-500/20 text-amber-300"
                        : "bg-rose-500/20 text-rose-300"
                  }`}
                >
                  {formatVerdictLabel(urlResult.verdict)} • Mức rủi ro: {urlResult.risk_score}/100
                </span>
              </div>
              {urlResult.findings.length === 0 ? (
                <p className="text-xs text-emerald-300">
                  Chưa phát hiện yêu cầu cấp quyền nguy hiểm hay tên miền giả mạo.
                </p>
              ) : (
                urlResult.findings.map((f, i) => (
                  <div
                    key={i}
                    className="rounded-lg border border-rose-500/30 bg-slate-950 p-2.5 text-xs text-rose-200"
                  >
                    • {f.detail}
                  </div>
                ))
              )}
            </div>
          )}

          {!artifactResult && !urlResult && (
            <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-6 text-center text-sm text-slate-400">
              Chọn tệp plugin / .apk hoặc dán đường link / quét mã QR ở bên trái để xem kết quả kiểm tra an toàn.
            </div>
          )}
        </div>
      </div>

      <QrScannerModal
        open={qrOpen}
        onClose={() => setQrOpen(false)}
        onDecoded={(decoded) => {
          setUrlInput(decoded);
          void handleScanUrl(decoded);
        }}
      />
    </div>
  );
};
