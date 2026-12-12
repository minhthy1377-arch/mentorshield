import React, { useEffect, useState } from "react";
import { QrCode, X } from "lucide-react";

interface QrScannerModalProps {
  open: boolean;
  onClose: () => void;
  onDecoded: (url: string) => void;
}

export const QrScannerModal: React.FC<QrScannerModalProps> = ({
  open,
  onClose,
  onDecoded,
}) => {
  const [cameraError, setCameraError] = useState<string>("");
  const [manualQrUrl, setManualQrUrl] = useState<string>("");

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    let scannerInstance: { stop: () => Promise<void>; clear: () => void } | null = null;

    (async () => {
      try {
        const { Html5Qrcode } = await import("html5-qrcode");
        if (cancelled) return;
        const qr = new Html5Qrcode("mentorshield-qr-reader");
        scannerInstance = qr;
        await qr.start(
          { facingMode: "environment" },
          { fps: 10, qrbox: { width: 220, height: 220 } },
          (decodedText: string) => {
            onDecoded(decodedText);
            onClose();
          },
          () => {
            // Ignore per-frame scan misses
          }
        );
      } catch {
        if (!cancelled) {
          setCameraError(
            "Không mở được camera trên thiết bị này. Bạn có thể dán trực tiếp link trích xuất từ mã QR bên dưới."
          );
        }
      }
    })();

    return () => {
      cancelled = true;
      if (scannerInstance) {
        scannerInstance
          .stop()
          .then(() => scannerInstance?.clear())
          .catch(() => {});
      }
    };
  }, [open, onClose, onDecoded]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-2xl">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <QrCode className="h-5 w-5 text-sky-400" />
            <h3 className="text-base font-semibold text-white">
              Quét QR An Toàn (Không tự mở link)
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mb-3 text-xs text-slate-400">
          Giải mã QR ngay trên trình duyệt rồi chuyển sang Scanner kiểm định eKYC / OAuth /
          typosquatting trước khi bạn bấm mở.
        </p>

        <div
          id="mentorshield-qr-reader"
          className="mb-3 min-h-[200px] overflow-hidden rounded-xl border border-slate-800 bg-slate-950"
        />

        {cameraError && (
          <div className="mb-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-200">
            {cameraError}
          </div>
        )}

        <div className="space-y-2">
          <label className="block text-xs font-medium text-slate-300">
            Hoặc dán nhanh URL từ mã QR để kiểm tra:
          </label>
          <div className="flex gap-2">
            <input
              type="url"
              value={manualQrUrl}
              onChange={(e) => setManualQrUrl(e.target.value)}
              placeholder="https://mentor-portal-verify-demo.xyz/ekyc"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-sky-500 focus:outline-none"
            />
            <button
              type="button"
              disabled={!manualQrUrl.trim()}
              onClick={() => {
                onDecoded(manualQrUrl.trim());
                onClose();
              }}
              className="rounded-lg bg-sky-600 px-3 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-40"
            >
              Soi QR
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
