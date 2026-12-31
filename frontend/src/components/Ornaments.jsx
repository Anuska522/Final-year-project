import React, { useEffect, useRef } from "react";
import { Sparkles } from "lucide-react";

/* Sleepy Moon & Cloud Header Crest matching reference mockup */
export function DreamyMoonLogo({ size = 46 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <circle cx="32" cy="32" r="29" fill="url(#moonCrestGrad)" stroke="#d9c6ff" strokeWidth="2" />
      <path
        d="M39 14c-8.5 1.8-14.5 9.8-13.2 18.8 1.2 8.2 8.3 14.2 16.5 14-6.4 3.5-14.6 1.8-19.3-4.3-5.4-7-3.8-17 3.4-22 3.8-2.6 8.3-3.5 12.6-2.5z"
        fill="#ffe8a3"
        stroke="#4f355c"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="M17 44.5c0-4.2 3.5-7.5 7.8-7.5 1.3-3.6 4.9-6 9-6 5 0 9.1 3.7 9.6 8.5 3.6.5 6.4 3.5 6.4 7.2 0 4-3.3 7.3-7.4 7.3H24.4c-4.1 0-7.4-3.4-7.4-7.5z"
        fill="#ffffff"
        stroke="#4f355c"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path d="M27.5 45.5q2 1.8 4 0M36.5 45.5q2 1.8 4 0" stroke="#4f355c" strokeWidth="1.6" strokeLinecap="round" />
      <ellipse cx="25.5" cy="48" rx="2.4" ry="1.4" fill="#ffb8d9" />
      <ellipse cx="42" cy="48" rx="2.4" ry="1.4" fill="#ffb8d9" />
      <path d="M48 16l1.3 3.4 3.4 1.3-3.4 1.3-1.3 3.4-1.3-3.4-3.4-1.3 3.4-1.3z" fill="#ff9cc6" />
      <defs>
        <linearGradient id="moonCrestGrad" x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#fff1f9" />
          <stop offset="100%" stopColor="#e8dcff" />
        </linearGradient>
      </defs>
    </svg>
  );
}

export function RibbonBow({ size = 22 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path
        d="M16 15.5C12.2 10.2 5.4 7.8 4.2 12.2C3 16.5 9.8 18.6 15.2 16.8"
        fill="#ffadd2"
        stroke="#7b4372"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M16 15.5C19.8 10.2 26.6 7.8 27.8 12.2C29 16.5 22.2 18.6 16.8 16.8"
        fill="#d7c2ff"
        stroke="#7b4372"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M14.2 17.5L8.6 26.2L12.5 24.4L14.5 27L15.8 18"
        fill="#ff96c5"
        stroke="#7b4372"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <path
        d="M17.8 17.5L23.4 26.2L19.5 24.4L17.5 27L16.2 18"
        fill="#c3a6ff"
        stroke="#7b4372"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="16" r="3.1" fill="#fff3f9" stroke="#7b4372" strokeWidth="1.6" />
    </svg>
  );
}

/* Mockup-Matched Illustrated Category Icons (Ink outline + Pastel tint) */
export function CategoryKawaiiIcon({ kind }) {
  if (kind === "plush") {
    return (
      <svg width="46" height="46" viewBox="0 0 64 64" fill="none" aria-hidden="true">
        <circle cx="20" cy="17" r="7" fill="#fbd2e5" stroke="#3b2649" strokeWidth="2.1" />
        <circle cx="44" cy="17" r="7" fill="#fbd2e5" stroke="#3b2649" strokeWidth="2.1" />
        <ellipse cx="32" cy="30" rx="15" ry="13" fill="#fff3f8" stroke="#3b2649" strokeWidth="2.1" />
        <ellipse cx="32" cy="48" rx="12" ry="10" fill="#e9ddff" stroke="#3b2649" strokeWidth="2.1" />
        <circle cx="26" cy="29" r="2" fill="#3b2649" />
        <circle cx="38" cy="29" r="2" fill="#3b2649" />
        <ellipse cx="32" cy="34" rx="4.5" ry="3.2" fill="#ffd2e6" stroke="#3b2649" strokeWidth="1.6" />
        <ellipse cx="22" cy="33" rx="2.6" ry="1.5" fill="#ff9cc6" />
        <ellipse cx="42" cy="33" rx="2.6" ry="1.5" fill="#ff9cc6" />
      </svg>
    );
  }
  if (kind === "stationery") {
    return (
      <svg width="46" height="46" viewBox="0 0 64 64" fill="none" aria-hidden="true">
        <rect x="14" y="12" width="30" height="40" rx="6" fill="#e8dcff" stroke="#3b2649" strokeWidth="2.1" />
        <rect x="19" y="18" width="20" height="12" rx="3" fill="#fff7fb" stroke="#3b2649" strokeWidth="1.6" />
        <path d="M12 20h6M12 28h6M12 36h6M12 44h6" stroke="#3b2649" strokeWidth="2.1" strokeLinecap="round" />
        <path d="M40 38l11-12 5 5-11 12-6 1 1-6z" fill="#ffadd2" stroke="#3b2649" strokeWidth="2" strokeLinejoin="round" />
      </svg>
    );
  }
  if (kind === "console") {
    return (
      <svg width="46" height="46" viewBox="0 0 64 64" fill="none" aria-hidden="true">
        <circle cx="24" cy="18" r="7" fill="#fff2b2" stroke="#3b2649" strokeWidth="2" />
        <rect x="35" y="14" width="14" height="10" rx="2.5" fill="#ffd6e8" stroke="#3b2649" strokeWidth="1.8" />
        <path d="M14 40c0-5 4-9 9-9h18c5 0 9 4 9 9v9H14v-9z" fill="#e6dbff" stroke="#3b2649" strokeWidth="2.1" />
        <rect x="18" y="37" width="28" height="7" rx="3.5" fill="#fff7fb" stroke="#3b2649" strokeWidth="1.7" />
        <path d="M17 49v5M47 49v5" stroke="#3b2649" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
    );
  }
  return (
    <svg width="46" height="46" viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <circle cx="25" cy="24" r="10" fill="none" stroke="#3b2649" strokeWidth="2.2" />
      <path d="M22 14l3-5 3 5z" fill="#ffadd2" stroke="#3b2649" strokeWidth="1.7" />
      <path d="M36 27h16l5 7-13 15-13-15 5-7z" fill="#e5d4ff" stroke="#3b2649" strokeWidth="2.1" strokeLinejoin="round" />
      <path d="M31 34h26M44 27l-5 7 5 15 5-15-5-7z" stroke="#3b2649" strokeWidth="1.5" />
    </svg>
  );
}

const PETALS = [
  { left: "4%", delay: "0s", dur: "16s", size: 15 },
  { left: "16%", delay: "3.5s", dur: "19s", size: 12 },
  { left: "31%", delay: "6s", dur: "17s", size: 15 },
  { left: "48%", delay: "1.2s", dur: "21s", size: 13 },
  { left: "64%", delay: "4.5s", dur: "18s", size: 15 },
  { left: "79%", delay: "2.2s", dur: "20s", size: 12 },
  { left: "92%", delay: "5.8s", dur: "16s", size: 14 },
];

const STARS = [
  { left: "7%", top: "12%", delay: "0s", color: "#fff7c2" },
  { left: "15%", top: "80%", delay: "0.9s", color: "#ffadd2" },
  { left: "88%", top: "14%", delay: "1.4s", color: "#ffffff" },
  { left: "93%", top: "62%", delay: "0.4s", color: "#e5d1ff" },
  { left: "5%", top: "42%", delay: "1.8s", color: "#ffd8ea" },
  { left: "95%", top: "36%", delay: "2.1s", color: "#fff3b8" },
];

const BUTTERFLIES = [
  { top: "16%", delay: "0s", dur: "28s", scale: 0.95, wing: "#d5b8ff" },
  { top: "48%", delay: "-11s", dur: "34s", scale: 0.85, wing: "#ffb3d8" },
  { top: "74%", delay: "-19s", dur: "31s", scale: 0.8, wing: "#ffd8be" },
];

const BOKEH = [
  { left: "6%", top: "18%", size: 140, color: "rgba(255, 198, 226, 0.48)", dur: "11s" },
  { left: "84%", top: "14%", size: 165, color: "rgba(218, 194, 255, 0.48)", dur: "13s" },
  { left: "11%", top: "74%", size: 150, color: "rgba(225, 200, 255, 0.42)", dur: "12s" },
  { left: "82%", top: "78%", size: 155, color: "rgba(255, 218, 200, 0.44)", dur: "14s" },
];

export function FloatingPetals() {
  const layerRef = useRef(null);

  useEffect(() => {
    const reduced =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
    if (reduced) return undefined;

    let rafId = null;
    const onMove = (e) => {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = null;
        if (!layerRef.current) return;
        const x = (e.clientX / Math.max(window.innerWidth, 1) - 0.5) * 18;
        const y = (e.clientY / Math.max(window.innerHeight, 1) - 0.5) * 14;
        layerRef.current.style.setProperty("--px", `${x.toFixed(1)}px`);
        layerRef.current.style.setProperty("--py", `${y.toFixed(1)}px`);
      });
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    return () => {
      window.removeEventListener("pointermove", onMove);
      if (rafId) cancelAnimationFrame(rafId);
    };
  }, []);

  return (
    <div className="petal-canvas" ref={layerRef} aria-hidden="true">
      {/* Glowing Bokeh Orbs */}
      {BOKEH.map((b, idx) => (
        <div
          key={`bokeh-${idx}`}
          className="bokeh-orb"
          style={{
            left: b.left,
            top: b.top,
            width: b.size,
            height: b.size,
            background: b.color,
            animationDuration: b.dur,
          }}
        />
      ))}

      {/* Soft Floating Pastel Clouds */}
      <svg className="dream-cloud dream-cloud-left" width="220" height="96" viewBox="0 0 220 96" fill="none">
        <path
          d="M28 74c-13 0-22-9-22-21s9-21 22-21c3-13 15-22 30-22 14 0 26 8 30 20 5-3 11-5 18-5 16 0 29 12 31 27 11 1 20 10 20 22 0 11-9 20-21 20H28z"
          fill="rgba(255, 240, 248, 0.72)"
        />
      </svg>
      <svg className="dream-cloud dream-cloud-right" width="250" height="106" viewBox="0 0 250 106" fill="none">
        <path
          d="M36 82c-15 0-26-10-26-23 0-12 10-22 23-23 4-15 18-26 36-26 16 0 30 9 35 23 6-4 13-6 21-6 18 0 33 13 35 30 13 2 22 11 22 25 0 13-10 23-24 23H36z"
          fill="rgba(241, 232, 255, 0.7)"
        />
      </svg>

      {/* Gently Flying Pastel Butterflies */}
      {BUTTERFLIES.map((bf, idx) => (
        <div
          key={`bf-${idx}`}
          className="pastel-butterfly"
          style={{
            top: bf.top,
            animationDelay: bf.delay,
            animationDuration: bf.dur,
            transform: `scale(${bf.scale})`,
          }}
        >
          <svg width="28" height="24" viewBox="0 0 32 28" fill="none">
            <g className="wing-flap">
              <path d="M16 14C10 5 2 6 3 13c1 5 8 7 13 3z" fill={bf.wing} fillOpacity="0.85" stroke="#8f6ea8" strokeWidth="1.2" />
              <path d="M16 16c-5 2-9 7-5 10 3 2 6-2 5-10z" fill={bf.wing} fillOpacity="0.7" stroke="#8f6ea8" strokeWidth="1.1" />
              <path d="M16 14c6-9 14-8 13-1-1 5-8 7-13 3z" fill={bf.wing} fillOpacity="0.85" stroke="#8f6ea8" strokeWidth="1.2" />
              <path d="M16 16c5 2 9 7 5 10-3 2-6-2-5-10z" fill={bf.wing} fillOpacity="0.7" stroke="#8f6ea8" strokeWidth="1.1" />
            </g>
            <line x1="16" y1="9" x2="16" y2="22" stroke="#6c4d84" strokeWidth="1.6" strokeLinecap="round" />
          </svg>
        </div>
      ))}

      {/* Falling Sakura Blossoms & Pastel Hearts */}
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
          {idx % 2 === 0 ? (
            <path
              d="M12 20s-6.5-4.2-8-8.5C2.6 7.8 5 4.8 8.2 4.8c1.8 0 3.1 1 3.8 2.1.7-1.1 2-2.1 3.8-2.1 3.2 0 5.6 3 4.2 6.7C18.5 15.8 12 20 12 20z"
              fill="#ffb6d9"
            />
          ) : (
            <path
              d="M12 2C14.8 5.2 18.5 7.5 18.5 12.2C18.5 16.2 15.6 20 12 21.8C8.4 20 5.5 16.2 5.5 12.2C5.5 7.5 9.2 5.2 12 2Z"
              fill="#e3c7ff"
            />
          )}
        </svg>
      ))}

      {/* Twinkling Stars */}
      {STARS.map((s, idx) => (
        <svg
          key={`star-${idx}`}
          className="twinkle-star"
          width="16"
          height="16"
          viewBox="0 0 24 24"
          style={{ left: s.left, top: s.top, animationDelay: s.delay }}
        >
          <path
            d="M12 1L14.6 9.4L23 12L14.6 14.6L12 23L9.4 14.6L1 12L9.4 9.4Z"
            fill={s.color}
          />
        </svg>
      ))}
    </div>
  );
}

/* Hand-Drawn Decorative Stickers Placed Gently Inside Empty Card Margins */
export function MarginDoodleStickers() {
  return (
    <div className="margin-stickers" aria-hidden="true">
      {/* Left Side Doodles */}
      <svg className="sticker-item sticker-l1" width="38" height="38" viewBox="0 0 40 40" fill="none">
        <path d="M22 6l2 5 5 1.5-4 3 1 5-4-2.5-4 2.5 1-5-4-3 5-1.5z" fill="#ffe799" stroke="#5b3d6d" strokeWidth="1.5" strokeLinejoin="round" />
      </svg>
      <svg className="sticker-item sticker-l2" width="44" height="44" viewBox="0 0 48 48" fill="none">
        <path d="M26 10c-8 1-14 8-13 16 1 7 7 13 15 12-5 3-12 2-16-3-5-6-3-16 3-20 4-3 8-4 11-5z" fill="#ffe799" stroke="#5b3d6d" strokeWidth="1.6" />
        <path d="M35 12c-1.5-2.5-5.5-2.2-6 1-.4 2.5 2.5 4.8 6 7 3.5-2.2 6.4-4.5 6-7-.5-3.2-4.5-3.5-6-1z" fill="#ff9cc6" stroke="#5b3d6d" strokeWidth="1.4" />
      </svg>
      <svg className="sticker-item sticker-l3" width="36" height="36" viewBox="0 0 40 40" fill="none">
        <circle cx="12" cy="14" r="2.2" stroke="#7d5e91" strokeWidth="1.4" />
        <path d="M24 18l1.8 4.4 4.2.5-3.2 2.8.8 4.2-3.6-2.1-3.6 2.1.8-4.2-3.2-2.8 4.2-.5z" fill="#e5d1ff" stroke="#5b3d6d" strokeWidth="1.4" />
      </svg>

      {/* Right Side Doodles */}
      <svg className="sticker-item sticker-r1" width="36" height="36" viewBox="0 0 40 40" fill="none">
        <path d="M20 8l2.2 5.4 5.8.7-4.3 3.7 1.2 5.6-4.9-2.8-4.9 2.8 1.2-5.6-4.3-3.7 5.8-.7z" fill="#fff0a6" stroke="#5b3d6d" strokeWidth="1.5" />
      </svg>
      <svg className="sticker-item sticker-r2" width="44" height="44" viewBox="0 0 48 48" fill="none">
        <path d="M22 10c-7 2-11 8-10 15 1 6 6 11 13 11-5 2-11 1-14-4-4-5-2-14 3-18 3-2 6-3 8-4z" fill="#ffe799" stroke="#5b3d6d" strokeWidth="1.5" />
        <path d="M32 28c-1.5-2.5-5.5-2.2-6 1-.4 2.5 2.5 4.8 6 7 3.5-2.2 6.4-4.5 6-7-.5-3.2-4.5-3.5-6-1z" fill="#e3c7ff" stroke="#5b3d6d" strokeWidth="1.4" />
      </svg>
      <svg className="sticker-item sticker-r3" width="40" height="40" viewBox="0 0 44 44" fill="none">
        <path d="M16 14c-1.2-2-4.5-1.8-4.8.8-.3 2 2 3.8 4.8 5.5 2.8-1.7 5.1-3.5 4.8-5.5-.3-2.6-3.6-2.8-4.8-.8z" fill="#ffb8d9" stroke="#5b3d6d" strokeWidth="1.4" />
        <path d="M29 24c-1-1.6-3.6-1.4-3.8.6-.2 1.6 1.6 3 3.8 4.4 2.2-1.4 4-2.8 3.8-4.4-.2-2-2.8-2.2-3.8-.6z" fill="#d9c2ff" stroke="#5b3d6d" strokeWidth="1.3" />
      </svg>
    </div>
  );
}

const BURST_VECTORS = [
  { dx: "-170px", dy: "-115px", rot: "-35deg", color: "#ff9cc6", shape: "heart" },
  { dx: "165px", dy: "-125px", rot: "35deg", color: "#c3a6ff", shape: "star" },
  { dx: "-110px", dy: "-180px", rot: "60deg", color: "#ffe196", shape: "star" },
  { dx: "110px", dy: "-190px", rot: "-55deg", color: "#ffb3d8", shape: "heart" },
  { dx: "-210px", dy: "15px", rot: "-25deg", color: "#d7baff", shape: "star" },
  { dx: "210px", dy: "12px", rot: "45deg", color: "#ffadd2", shape: "heart" },
  { dx: "-130px", dy: "120px", rot: "75deg", color: "#f8c7ff", shape: "star" },
  { dx: "140px", dy: "115px", rot: "-75deg", color: "#ff9cc6", shape: "heart" },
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
