import React from "react";
import { Sparkles } from "lucide-react";

export function RibbonBow({ size = 22 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path
        d="M16 15.5C12.2 10.2 5.4 7.8 4.2 12.2C3 16.5 9.8 18.6 15.2 16.8"
        fill="#ff9cc6"
        stroke="#c92a63"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M16 15.5C19.8 10.2 26.6 7.8 27.8 12.2C29 16.5 22.2 18.6 16.8 16.8"
        fill="#ff9cc6"
        stroke="#c92a63"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M14.2 17.5L8.6 26.2L12.5 24.4L14.5 27L15.8 18"
        fill="#f779ae"
        stroke="#c92a63"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <path
        d="M17.8 17.5L23.4 26.2L19.5 24.4L17.5 27L16.2 18"
        fill="#f779ae"
        stroke="#c92a63"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="16" r="3.1" fill="#ffe3ef" stroke="#c92a63" strokeWidth="1.6" />
    </svg>
  );
}

const PETALS = [
  { left: "4%", delay: "0s", dur: "14s", size: 15 },
  { left: "14%", delay: "3s", dur: "17s", size: 12 },
  { left: "26%", delay: "6s", dur: "15s", size: 16 },
  { left: "42%", delay: "1.5s", dur: "19s", size: 12 },
  { left: "58%", delay: "4.5s", dur: "16s", size: 15 },
  { left: "73%", delay: "2s", dur: "18s", size: 12 },
  { left: "86%", delay: "7s", dur: "14s", size: 16 },
  { left: "94%", delay: "0.8s", dur: "20s", size: 13 },
];

const BUBBLES = [
  { left: "9%", delay: "0s", dur: "13s", size: 22 },
  { left: "34%", delay: "4s", dur: "16s", size: 16 },
  { left: "66%", delay: "2s", dur: "14s", size: 20 },
  { left: "89%", delay: "5s", dur: "18s", size: 18 },
];

const STARS = [
  { left: "18%", top: "14%", delay: "0s" },
  { left: "48%", top: "9%", delay: "1.1s" },
  { left: "78%", top: "18%", delay: "0.6s" },
  { left: "91%", top: "48%", delay: "1.8s" },
  { left: "7%", top: "68%", delay: "0.9s" },
];

export function FloatingPetals() {
  return (
    <div className="petal-canvas" aria-hidden="true">
      {PETALS.map((p, idx) => (
        <svg
          key={`petal-${idx}`}
          className="sakura-petal"
          width={p.size}
          height={p.size}
          viewBox="0 0 24 24"
          style={{
            left: p.left,
            animationDelay: p.delay,
            animationDuration: p.dur,
          }}
        >
          {idx % 3 === 0 ? (
            <path
              d="M12 20s-6.5-4.2-8-8.5C2.6 7.8 5 4.8 8.2 4.8c1.8 0 3.1 1 3.8 2.1.7-1.1 2-2.1 3.8-2.1 3.2 0 5.6 3 4.2 6.7C18.5 15.8 12 20 12 20z"
              fill="#ffa8d0"
            />
          ) : (
            <path
              d="M12 2C14.8 5.2 18.5 7.5 18.5 12.2C18.5 16.2 15.6 20 12 21.8C8.4 20 5.5 16.2 5.5 12.2C5.5 7.5 9.2 5.2 12 2Z"
              fill={idx % 2 === 0 ? "#ffb6d5" : "#f0c2ff"}
            />
          )}
        </svg>
      ))}

      {BUBBLES.map((b, idx) => (
        <svg
          key={`bubble-${idx}`}
          className="pastel-bubble"
          width={b.size}
          height={b.size}
          viewBox="0 0 24 24"
          style={{
            left: b.left,
            animationDelay: b.delay,
            animationDuration: b.dur,
          }}
        >
          <circle cx="12" cy="12" r="10" fill="#ffffff" fillOpacity="0.35" stroke="#ff9cc6" strokeWidth="1.4" />
          <circle cx="8.5" cy="8.5" r="2" fill="#ffffff" fillOpacity="0.85" />
        </svg>
      ))}

      {STARS.map((s, idx) => (
        <svg
          key={`star-${idx}`}
          className="twinkle-star"
          width="14"
          height="14"
          viewBox="0 0 24 24"
          style={{ left: s.left, top: s.top, animationDelay: s.delay }}
        >
          <path
            d="M12 1L14.6 9.4L23 12L14.6 14.6L12 23L9.4 14.6L1 12L9.4 9.4Z"
            fill={idx % 2 === 0 ? "#ff7eb3" : "#d896ff"}
          />
        </svg>
      ))}
    </div>
  );
}

const BURST_VECTORS = [
  { dx: "-190px", dy: "-130px", rot: "-40deg", color: "#ff7eb3", shape: "heart" },
  { dx: "180px", dy: "-140px", rot: "35deg", color: "#e64980", shape: "star" },
  { dx: "-120px", dy: "-200px", rot: "70deg", color: "#f5c6ff", shape: "heart" },
  { dx: "120px", dy: "-210px", rot: "-65deg", color: "#ffa8d0", shape: "star" },
  { dx: "-240px", dy: "20px", rot: "-25deg", color: "#e64980", shape: "star" },
  { dx: "240px", dy: "15px", rot: "45deg", color: "#ff9cc6", shape: "heart" },
  { dx: "-150px", dy: "130px", rot: "90deg", color: "#dab6fc", shape: "star" },
  { dx: "160px", dy: "120px", rot: "-90deg", color: "#ff7eb3", shape: "heart" },
  { dx: "0px", dy: "-230px", rot: "15deg", color: "#ff85b3", shape: "heart" },
  { dx: "-60px", dy: "170px", rot: "-45deg", color: "#f797be", shape: "star" },
  { dx: "70px", dy: "165px", rot: "55deg", color: "#e64980", shape: "star" },
  { dx: "210px", dy: "-60px", rot: "110deg", color: "#ffb6d5", shape: "heart" },
];

export function SparkleBurst({ burstKey }) {
  if (!burstKey) return null;
  return (
    <div className="burst-layer" key={burstKey} aria-hidden="true">
      {BURST_VECTORS.map((v, idx) => (
        <svg
          key={idx}
          className="burst-piece"
          width="18"
          height="18"
          viewBox="0 0 24 24"
          style={{
            "--dx": v.dx,
            "--dy": v.dy,
            "--rot": v.rot,
          }}
        >
          {v.shape === "heart" ? (
            <path
              d="M12 21s-7-4.5-8.8-9.2C1.7 7.8 4.4 4.5 7.9 4.5c2 0 3.4 1.1 4.1 2.3.7-1.2 2.1-2.3 4.1-2.3 3.5 0 6.2 3.3 4.7 7.3C19 16.5 12 21 12 21z"
              fill={v.color}
            />
          ) : (
            <path
              d="M12 2l2.6 6.7L21.5 9.3l-5.3 4.6L17.8 21 12 17.2 6.2 21l1.6-7.1L2.5 9.3l6.9-.6L12 2z"
              fill={v.color}
            />
          )}
        </svg>
      ))}
    </div>
  );
}

export function ToastStack({ toasts }) {
  if (!toasts.length) return null;
  return (
    <div className="toast-stack" aria-live="polite">
      {toasts.map((t) => (
        <div className="toast-pill" key={t.id}>
          <Sparkles size={15} />
          {t.text}
        </div>
      ))}
    </div>
  );
}
