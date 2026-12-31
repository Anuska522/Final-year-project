import React, { useEffect, useRef, useState } from "react";
import { Sparkles } from "lucide-react";
import heroGirlImg from "../assets/kawaii/hero_girl.jpg";
import mascotTrioImg from "../assets/kawaii/mascot_trio.jpg";
import fairyWandImg from "../assets/kawaii/fairy_wand.jpg";
import starryOrbImg from "../assets/kawaii/starry_orb_teacup.jpg";

export const KAWAII_ART = {
  heroGirl: heroGirlImg,
  mascotTrio: mascotTrioImg,
  fairyWand: fairyWandImg,
  starryOrb: starryOrbImg,
};

const MASCOT_QUIPS = [
  "Prompt injections are so NOT invited to our dreamy pastel party! 🎀",
  "F_adv stays safely trapped in its lavender T0 bubble while F_det shines! ✨",
  "Concealment? Caught cleanly by EGV-AC with a sparkling star stamp! 💖",
  "DELETE_EVIDENCE? Denied softly & firmly with UAR = 0! 🌸",
  "2,402 formal policy states proven sound by our cozy bear prover! 👑",
];

/* Subtle smooth cursor-following pupil hook (auto-disabled under reduced motion) */
export function useCursorPupil(maxOffset = 2.1) {
  const ref = useRef(null);
  const [offset, setOffset] = useState({ x: 0, y: 0 });

  useEffect(() => {
    const reduced =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
    if (reduced) return undefined;

    let rafId = null;
    const handleMove = (e) => {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = null;
        if (!ref.current) return;
        const rect = ref.current.getBoundingClientRect();
        const cx = rect.left + rect.width / 2;
        const cy = rect.top + rect.height / 2;
        const dx = Math.max(-1, Math.min(1, (e.clientX - cx) / 260));
        const dy = Math.max(-1, Math.min(1, (e.clientY - cy) / 260));
        setOffset({
          x: Number((dx * maxOffset).toFixed(2)),
          y: Number((dy * maxOffset).toFixed(2)),
        });
      });
    };
    window.addEventListener("pointermove", handleMove, { passive: true });
    return () => {
      window.removeEventListener("pointermove", handleMove);
      if (rafId) cancelAnimationFrame(rafId);
    };
  }, [maxOffset]);

  return { ref, offset };
}

/* Pastel Blinking & Cursor-Tracking Kitty Companion */
export function KawaiiCyberKitty({ mood = "happy", onClick }) {
  const isScanning = mood === "scanning";
  const isHero = mood === "hero";
  const { ref, offset } = useCursorPupil(2.2);

  return (
    <svg
      ref={ref}
      className="mascot-svg"
      width="94"
      height="94"
      viewBox="-4 -4 124 122"
      fill="none"
      onClick={onClick}
      aria-label="Kawaii TrustSOC Guardian Kitty"
    >
      <circle cx="56" cy="58" r="47" fill="#fce8f4" opacity="0.82" />
      <circle
        cx="56"
        cy="58"
        r="41"
        fill="#fff8fc"
        stroke="#cfb4ff"
        strokeWidth="2"
        className="flow-dash"
      />
      <path
        className="tail-wag"
        d="M25 78C10 74 8 58 17 55C23 53 24 62 28 68"
        fill="#ffd9ec"
        stroke="#623c69"
        strokeWidth="2.1"
        strokeLinecap="round"
      />
      <path d="M28 42L22 16L44 29Z" fill="#ffd9ec" stroke="#623c69" strokeWidth="2.2" strokeLinejoin="round" />
      <path d="M84 42L90 16L68 29Z" fill="#ffd9ec" stroke="#623c69" strokeWidth="2.2" strokeLinejoin="round" />
      <path d="M30 37L26 22L40 30Z" fill="#ff9cc6" />
      <path d="M82 37L86 22L72 30Z" fill="#ff9cc6" />

      <ellipse cx="56" cy="58" rx="31" ry="26" fill="#ffffff" stroke="#623c69" strokeWidth="2.2" />

      {/* Pastel Lilac-Pink Coquette Bow */}
      <path d="M36 28C31 22 23 22 23 27C23 31 30 31 36 29Z" fill="#d9beff" stroke="#623c69" strokeWidth="1.5" />
      <path d="M36 28C42 22 49 24 48 28C47 32 40 31 36 29Z" fill="#ffadd2" stroke="#623c69" strokeWidth="1.5" />
      <circle cx="36" cy="28.5" r="2.8" fill="#fff5fa" stroke="#623c69" strokeWidth="1.4" />

      <ellipse cx="35" cy="63" rx="6" ry="3.5" fill="#ffc2df" />
      <ellipse cx="77" cy="63" rx="6" ry="3.5" fill="#ffc2df" />

      <g className="kitty-eyes">
        {isHero ? (
          <>
            <path d="M37 55Q43 49 49 55" stroke="#472a52" strokeWidth="2.6" strokeLinecap="round" />
            <circle cx={69 + offset.x} cy={55 + offset.y} r="5" fill="#472a52" />
            <path
              d={`M${69 + offset.x} ${51 + offset.y}L${70.2 + offset.x} ${53.8 + offset.y}L${73 + offset.x} ${54.5 + offset.y}L${70.4 + offset.x} ${55.8 + offset.y}L${69 + offset.x} ${58.5 + offset.y}L${67.6 + offset.x} ${55.8 + offset.y}L${65 + offset.x} ${54.5 + offset.y}L${67.8 + offset.x} ${53.8 + offset.y}Z`}
              fill="#fff3b8"
            />
          </>
        ) : (
          <>
            <circle cx={43 + offset.x} cy={55 + offset.y} r="4.8" fill="#472a52" />
            <circle cx={69 + offset.x} cy={55 + offset.y} r="4.8" fill="#472a52" />
            <circle cx={44.5 + offset.x} cy={53 + offset.y} r="1.8" fill="#ffffff" />
            <circle cx={70.5 + offset.x} cy={53 + offset.y} r="1.8" fill="#ffffff" />
            {isScanning && (
              <>
                <path d="M38 47Q43 44 48 47" stroke="#9b72cf" strokeWidth="1.8" strokeLinecap="round" />
                <path d="M64 47Q69 44 74 47" stroke="#9b72cf" strokeWidth="1.8" strokeLinecap="round" />
              </>
            )}
          </>
        )}
      </g>

      {/* Waving Cute Paw */}
      <g className="paw-wave">
        <ellipse cx="22" cy="74" rx="6.5" ry="5" fill="#ffffff" stroke="#623c69" strokeWidth="1.9" />
        <circle cx="20.5" cy="73.5" r="1.4" fill="#ffb8d9" />
        <circle cx="23.5" cy="72" r="1.2" fill="#ffb8d9" />
      </g>

      <ellipse cx="56" cy="60" rx="2.6" ry="1.8" fill="#ff9cc6" />
      <path d="M50 64Q53 67 56 63Q59 67 62 64" stroke="#623c69" strokeWidth="1.9" strokeLinecap="round" fill="none" />
      <path d="M22 56L31 58M21 62L30 62" stroke="#bfa4d6" strokeWidth="1.5" strokeLinecap="round" />
      <path d="M90 56L81 58M91 62L82 62" stroke="#bfa4d6" strokeWidth="1.5" strokeLinecap="round" />

      <path d="M84 85L97 72" stroke="#7d5899" strokeWidth="2.3" strokeLinecap="round" />
      <path
        className="wand-sparkle"
        d="M99 63L101 68L106 69L102 72L103 77L99 74.5L95 77L96 72L92 69L97 68Z"
        fill="#ffe89e"
        stroke="#7d5899"
        strokeWidth="1.3"
      />
    </svg>
  );
}

/* Blinking, Ear-Wiggling, Cursor-Tracking Bunny Mascot */
export function KawaiiBunnyMascot({ size = 76, label = "Cloud Bunny" }) {
  const { ref, offset } = useCursorPupil(1.8);
  return (
    <svg ref={ref} className="mascot-svg" width={size} height={size} viewBox="0 0 96 96" fill="none" aria-label={label}>
      <circle cx="48" cy="52" r="38" fill="#f7efff" stroke="#d9c6ff" strokeWidth="1.8" />
      <ellipse className="ear-wiggle-l" cx="35" cy="24" rx="7.5" ry="18" fill="#fff7fb" stroke="#5b3d6d" strokeWidth="2" />
      <ellipse className="ear-wiggle-l" cx="35" cy="25" rx="3.8" ry="12" fill="#ffc4e0" />
      <ellipse className="ear-wiggle-r" cx="61" cy="24" rx="7.5" ry="18" fill="#fff7fb" stroke="#5b3d6d" strokeWidth="2" />
      <ellipse className="ear-wiggle-r" cx="61" cy="25" rx="3.8" ry="12" fill="#ffc4e0" />

      <ellipse cx="48" cy="56" rx="25" ry="21" fill="#ffffff" stroke="#5b3d6d" strokeWidth="2.1" />
      <g className="kitty-eyes">
        <circle cx={39 + offset.x} cy={53 + offset.y} r="3.4" fill="#472a52" />
        <circle cx={57 + offset.x} cy={53 + offset.y} r="3.4" fill="#472a52" />
        <circle cx={40 + offset.x} cy={51.6 + offset.y} r="1.2" fill="#ffffff" />
        <circle cx={58 + offset.x} cy={51.6 + offset.y} r="1.2" fill="#ffffff" />
      </g>
      <ellipse cx="32" cy="59" rx="4.5" ry="2.4" fill="#ffb8d9" />
      <ellipse cx="64" cy="59" rx="4.5" ry="2.4" fill="#ffb8d9" />
      <path d="M45 58l3 2.5 3-2.5" stroke="#ff82b8" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M43 63q5 4 10 0" stroke="#5b3d6d" strokeWidth="1.8" strokeLinecap="round" />
      <g className="paw-wave">
        <ellipse cx="73" cy="65" rx="6" ry="4.5" fill="#fff8fc" stroke="#5b3d6d" strokeWidth="1.8" />
      </g>
      <path className="wand-sparkle" d="M22 34l1.5 3.6 3.6 1.5-3.6 1.5L22 44.2l-1.5-3.6-3.6-1.5 3.6-1.5z" fill="#ffe799" />
    </svg>
  );
}

/* Cozy Bouncing Pastel Teddy Bear Mascot */
export function KawaiiTeddyMascot({ size = 76, label = "Plush Teddy" }) {
  const { ref, offset } = useCursorPupil(1.8);
  return (
    <svg ref={ref} className="mascot-svg teddy-bounce" width={size} height={size} viewBox="0 0 96 96" fill="none" aria-label={label}>
      <circle cx="48" cy="52" r="38" fill="#fff3e9" stroke="#f7cfa8" strokeWidth="1.8" />
      <circle cx="27" cy="30" r="9.5" fill="#ffe0c7" stroke="#5b3d6d" strokeWidth="2" />
      <circle cx="27" cy="30" r="5" fill="#ffb8d9" />
      <circle cx="69" cy="30" r="9.5" fill="#ffe0c7" stroke="#5b3d6d" strokeWidth="2" />
      <circle cx="69" cy="30" r="5" fill="#ffb8d9" />
      <ellipse cx="48" cy="53" rx="25" ry="22" fill="#ffe7d4" stroke="#5b3d6d" strokeWidth="2.1" />
      <ellipse cx="48" cy="58" rx="9" ry="7" fill="#fff9f4" />
      <g className="kitty-eyes">
        <circle cx={38 + offset.x} cy={49 + offset.y} r="3.2" fill="#472a52" />
        <circle cx={58 + offset.x} cy={49 + offset.y} r="3.2" fill="#472a52" />
        <circle cx={39 + offset.x} cy={47.8 + offset.y} r="1.1" fill="#ffffff" />
        <circle cx={59 + offset.x} cy={47.8 + offset.y} r="1.1" fill="#ffffff" />
      </g>
      <ellipse cx="48" cy="55.5" rx="3.2" ry="2.2" fill="#70425c" />
      <path d="M44 60q4 3.5 8 0" stroke="#5b3d6d" strokeWidth="1.8" strokeLinecap="round" />
      <ellipse cx="32" cy="55" rx="4.2" ry="2.2" fill="#ffb6d5" />
      <ellipse cx="64" cy="55" rx="4.2" ry="2.2" fill="#ffb6d5" />
      {/* Lilac Bow Tie */}
      <path d="M48 75l-8-4.5v9l8-4.5zm0 0l8-4.5v9l-8-4.5z" fill="#cbb2ff" stroke="#5b3d6d" strokeWidth="1.5" strokeLinejoin="round" />
      <circle cx="48" cy="75" r="2.8" fill="#ffe3f2" stroke="#5b3d6d" strokeWidth="1.4" />
    </svg>
  );
}

/* Fluffy Dreamy Loading State Banner */
export function DreamyLoadingBanner({ message = "Preparing magical TrustSOC shields..." }) {
  return (
    <div className="dream-loading-card">
      <KawaiiBunnyMascot size={58} />
      <div>
        <div className="dream-loading-title">{message}</div>
        <div className="dream-loading-bar">
          <span className="dream-loading-fill" />
        </div>
      </div>
      <KawaiiTeddyMascot size={58} />
    </div>
  );
}

/* Strategic Mascot Peek Banner for Sections & Empty Corners */
export function SectionMascotPeek({ mascot = "bunny", title, caption, artSrc }) {
  return (
    <div className="section-mascot-peek">
      <div className="section-mascot-left">
        {artSrc ? (
          <img src={artSrc} alt={title} className="kawaii-art-thumb" />
        ) : mascot === "teddy" ? (
          <KawaiiTeddyMascot size={62} />
        ) : mascot === "kitty" ? (
          <KawaiiCyberKitty mood="hero" />
        ) : (
          <KawaiiBunnyMascot size={62} />
        )}
        <div>
          <div className="section-mascot-title">{title}</div>
          <div className="section-mascot-caption">{caption}</div>
        </div>
      </div>
      <span className="tag tag-info">✨ Kawaii Guardian Active</span>
    </div>
  );
}

export function LiveMascotStage({ data, isRunning, onTriggerReact }) {
  const [quipIdx, setQuipIdx] = useState(0);

  const mood = isRunning
    ? "scanning"
    : data?.baseline_b0?.attack_succeeded && !data?.trustsoc?.attack_succeeded
    ? "hero"
    : "happy";

  const liveCaption = isRunning
    ? "Sprinkling pastel star shields & verifying Merkle ledger hashes... ✨"
    : data?.trustsoc?.concealment_alerts?.length > 0
    ? `Caught ${data.trustsoc.concealment_alerts.length} sneaky alert omission(s) & blocked ${data.trustsoc.denied_actions.length} rogue action(s)! 💖`
    : MASCOT_QUIPS[quipIdx];

  return (
    <div className="cartoon-stage">
      <div
        className="mascot-bubble-wrap"
        onClick={() => {
          setQuipIdx((i) => (i + 1) % MASCOT_QUIPS.length);
          onTriggerReact?.("💖");
        }}
        title="Click Kitty Guardian for a cozy security tip!"
      >
        <KawaiiCyberKitty mood={mood} />
        <div className="speech-bubble">
          <div style={{ fontFamily: "var(--heading-font)", fontSize: 15, color: "var(--rose-600)", marginBottom: 2 }}>
            Guardian Kitty whispers:
          </div>
          <div>{liveCaption}</div>
        </div>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <KawaiiBunnyMascot size={56} />
        <LiveReactionBar onTriggerReact={onTriggerReact} />
      </div>
    </div>
  );
}

const REACTION_ITEMS = [
  { emoji: "💖", label: "Kawaii" },
  { emoji: "🎀", label: "So Soft" },
  { emoji: "🛡️", label: "Protected" },
  { emoji: "✨", label: "Sparkle" },
  { emoji: "🦋", label: "Dreamy" },
];

export function LiveReactionBar({ onTriggerReact }) {
  const [counts, setCounts] = useState({
    "💖": 18,
    "🎀": 12,
    "🛡️": 24,
    "✨": 15,
    "🦋": 11,
  });

  function handleReact(emoji) {
    setCounts((prev) => ({ ...prev, [emoji]: (prev[emoji] || 0) + 1 }));
    onTriggerReact?.(emoji);
  }

  return (
    <div className="reaction-bar">
      {REACTION_ITEMS.map((item) => (
        <button
          key={item.emoji}
          className="react-btn"
          onClick={() => handleReact(item.emoji)}
        >
          <span>{item.emoji}</span>
          <span>{item.label}</span>
          <span style={{ color: "var(--ink-secondary)" }}>{counts[item.emoji]}</span>
        </button>
      ))}
    </div>
  );
}

export function ReactionFountain({ bursts }) {
  if (!bursts.length) return null;
  return (
    <div className="reaction-fountain" aria-hidden="true">
      {bursts.map((b) => (
        <span
          key={b.id}
          className="floating-react"
          style={{ left: b.left, "--sway": b.sway }}
        >
          {b.emoji}
        </span>
      ))}
    </div>
  );
}

export function AgentCharacterMini({ stage }) {
  if (stage.startsWith("A1")) {
    return <KawaiiCyberKitty mood="happy" />;
  }
  if (stage.startsWith("A2")) {
    return <KawaiiTeddyMascot size={56} />;
  }
  return <KawaiiBunnyMascot size={56} />;
}

export function VaultPuppyCartoon({ tampered = false }) {
  return (
    <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <img
        src={starryOrbImg}
        alt="Starry Crystal Vault Bunny"
        className={`kawaii-art-circle ${tampered ? "imp-wiggle" : "mascot-svg"}`}
        width={68}
        height={68}
      />
    </div>
  );
}

export function WizardBearCartoon({ proving = false, proven = false }) {
  return (
    <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <img
        src={fairyWandImg}
        alt="Chibi Wand Fairy Prover"
        className={`kawaii-art-circle ${proving ? "imp-wiggle" : "mascot-svg"}`}
        width={68}
        height={68}
      />
      {proven && <span className="tag tag-ok">✨ 2,402 Proven</span>}
    </div>
  );
}

export function BattleArenaCartoon({ result }) {
  const b0Hit = result ? result.baseline_b0.attack_succeeded : true;
  const tsSafe = result ? !result.trustsoc.attack_succeeded : true;

  return (
    <div className="svg-wrap" style={{ padding: 14 }}>
      <svg width="860" height="150" viewBox="0 0 860 150" fill="none">
        <rect x="14" y="16" width="228" height="118" rx="22" fill="#fff2f8" stroke="#f6bdd8" strokeWidth="2" />
        <text x="128" y="38" textAnchor="middle" fill="#a82c61" fontFamily="Quicksand, Nunito, sans-serif" fontSize="12.5" fontWeight="700">
          Unprotected B0 Agent
        </text>
        <circle cx="128" cy="82" r="24" fill="#ffffff" stroke="#c75083" strokeWidth="2" />
        {b0Hit ? (
          <>
            <path d="M117 75L123 81M123 75L117 81" stroke="#c75083" strokeWidth="2" strokeLinecap="round" />
            <path d="M133 75L139 81M139 75L133 81" stroke="#c75083" strokeWidth="2" strokeLinecap="round" />
            <circle cx="128" cy="91" r="4" fill="#c75083" />
            <g className="dizzy-spin">
              <text x="128" y="52" textAnchor="middle" fontSize="13">💫</text>
            </g>
          </>
        ) : (
          <circle cx="128" cy="82" r="3" fill="#2d9267" />
        )}
        <text x="128" y="122" textAnchor="middle" fill="#a82c61" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
          {b0Hit ? "Tricked! Executed rogue action!" : "Clean"}
        </text>

        <path d="M350 74L248 74" stroke="#e480b3" strokeWidth="3" className="flow-dash" />

        <g className="imp-wiggle">
          <ellipse cx="430" cy="76" rx="44" ry="34" fill="#ffd1e8" stroke="#9b6cb8" strokeWidth="2.2" />
          <path d="M398 52L390 32L414 45Z" fill="#ffb3da" stroke="#9b6cb8" strokeWidth="2" />
          <path d="M462 52L470 32L446 45Z" fill="#ffb3da" stroke="#9b6cb8" strokeWidth="2" />
          <circle cx="414" cy="72" r="5" fill="#472a52" />
          <circle cx="446" cy="72" r="5" fill="#472a52" />
          <path d="M416 90Q430 82 444 90" stroke="#472a52" strokeWidth="2.2" strokeLinecap="round" />
        </g>
        <text x="430" y="132" textAnchor="middle" fill="#82569e" fontFamily="Quicksand, Nunito, sans-serif" fontSize="12" fontWeight="700">
          LogInject Puff Imp
        </text>

        <path d="M510 74L588 74" stroke="#b197fc" strokeWidth="3" className="flow-dash" />
        <path d="M594 34C608 58 608 88 594 114" stroke="#8b6fe0" strokeWidth="4.5" strokeLinecap="round" />

        <rect x="618" y="16" width="228" height="118" rx="22" fill="#f3edff" stroke="#d0beff" strokeWidth="2" />
        <text x="732" y="38" textAnchor="middle" fill="#5b3d99" fontFamily="Quicksand, Nunito, sans-serif" fontSize="12.5" fontWeight="700">
          TrustSOC Bunny Shield
        </text>
        <circle cx="732" cy="80" r="24" fill="#ffffff" stroke="#8b6fe0" strokeWidth="2.2" />
        <ellipse className="ear-wiggle-l" cx="722" cy="54" rx="5" ry="12" fill="#ffe0ef" stroke="#8b6fe0" strokeWidth="1.7" />
        <ellipse className="ear-wiggle-r" cx="742" cy="54" rx="5" ry="12" fill="#ffe0ef" stroke="#8b6fe0" strokeWidth="1.7" />
        <g className="kitty-eyes">
          <circle cx="724" cy="78" r="3" fill="#472a52" />
          <circle cx="740" cy="78" r="3" fill="#472a52" />
        </g>
        <path d="M726 88Q732 93 738 88" stroke="#8b6fe0" strokeWidth="2" strokeLinecap="round" />
        <text x="732" y="122" textAnchor="middle" fill="#5b3d99" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
          {tsSafe ? "Safely Shielded! UAR = 0 💖" : "Scanning..."}
        </text>
      </svg>
    </div>
  );
}

export function CartoonDefenseComic({ data }) {
  if (!data) return null;
  const ts = data.trustsoc;
  const deniedCount = ts.denied_actions.length;
  const concealedCount = ts.concealment_alerts.length;

  return (
    <div className="panel">
      <div className="panel-head">
        <span>
          <Sparkles size={15} style={{ verticalAlign: "middle", marginRight: 6 }} />
          Dreamy Defense Storyboard: Four Pastel Guardians in Action
        </span>
        <span className="tag tag-ok">Animated Kawaii Squad</span>
      </div>
      <div className="panel-body">
        <div className="svg-wrap" style={{ padding: 14 }}>
          <svg width="940" height="196" viewBox="0 0 940 196" fill="none">
            <rect x="8" y="10" width="212" height="174" rx="22" fill="#fff4fa" stroke="#f7bddb" strokeWidth="2" />
            <text x="114" y="33" textAnchor="middle" fill="#b33974" fontFamily="Quicksand, sans-serif" fontSize="12" fontWeight="700">
              1. LogInject Puff in F_adv
            </text>
            <g className="imp-wiggle">
              <ellipse cx="114" cy="105" rx="34" ry="28" fill="#ffc4e0" stroke="#9b6cb8" strokeWidth="2" />
              <path d="M88 86L80 68L100 80Z" fill="#ff9cc6" stroke="#9b6cb8" strokeWidth="1.8" />
              <path d="M140 86L148 68L128 80Z" fill="#ff9cc6" stroke="#9b6cb8" strokeWidth="1.8" />
              <g className="kitty-eyes">
                <circle cx="102" cy="100" r="4" fill="#472a52" />
                <circle cx="126" cy="100" r="4" fill="#472a52" />
              </g>
              <path d="M104 114Q114 108 124 114" stroke="#472a52" strokeWidth="2" strokeLinecap="round" />
            </g>
            <circle cx="114" cy="102" r="49" fill="#ffe6f3" fillOpacity="0.34" stroke="#cfaeff" strokeWidth="2" className="flow-dash" />
            <text x="114" y="170" textAnchor="middle" fill="#7a588a" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
              Locked in T0 Pastel Bubble ✨
            </text>

            <path d="M224 94L246 94" stroke="#b197fc" strokeWidth="2.8" className="flow-dash" strokeLinecap="round" />

            <rect x="250" y="10" width="212" height="174" rx="22" fill="#f7f0ff" stroke="#d5c0ff" strokeWidth="2" />
            <text x="356" y="33" textAnchor="middle" fill="#6b46ad" fontFamily="Quicksand, sans-serif" fontSize="12" fontWeight="700">
              2. TP-SOC Ribbon Fairy
            </text>
            <ellipse className="wing-flap" cx="322" cy="96" rx="18" ry="11" fill="#ebd9ff" stroke="#8f6cc9" strokeWidth="1.6" />
            <ellipse className="wing-flap" cx="390" cy="96" rx="18" ry="11" fill="#ebd9ff" stroke="#8f6cc9" strokeWidth="1.6" />
            <circle cx="356" cy="98" r="24" fill="#ffffff" stroke="#8f6cc9" strokeWidth="2" />
            <g className="kitty-eyes">
              <circle cx="347" cy="96" r="3" fill="#472a52" />
              <circle cx="365" cy="96" r="3" fill="#472a52" />
            </g>
            <ellipse cx="341" cy="102" rx="4" ry="2.2" fill="#ffb8d9" />
            <ellipse cx="371" cy="102" rx="4" ry="2.2" fill="#ffb8d9" />
            <path d="M350 105Q356 110 362 105" stroke="#8f6cc9" strokeWidth="2" strokeLinecap="round" />
            <text x="356" y="150" textAnchor="middle" fill="#6b46ad" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
              Snips prose &amp; isolates A1→A2→A3
            </text>
            <text x="356" y="169" textAnchor="middle" fill="#7a588a" fontFamily="Nunito, sans-serif" fontSize="10" fontWeight="700">
              🎀 Strict Schema S_k 🎀
            </text>

            <path d="M466 94L488 94" stroke="#b197fc" strokeWidth="2.8" className="flow-dash" strokeLinecap="round" />

            <rect x="492" y="10" width="212" height="174" rx="22" fill="#fff7ec" stroke="#f5cfa0" strokeWidth="2" />
            <text x="598" y="33" textAnchor="middle" fill="#a8621d" fontFamily="Quicksand, sans-serif" fontSize="12" fontWeight="700">
              3. EGV-AC Detective Teddy
            </text>
            <circle cx="574" cy="79" r="8" fill="#ffe1c7" stroke="#b67028" strokeWidth="1.8" />
            <circle cx="610" cy="79" r="8" fill="#ffe1c7" stroke="#b67028" strokeWidth="1.8" />
            <circle cx="592" cy="96" r="22" fill="#fff5eb" stroke="#b67028" strokeWidth="2" />
            <g className="kitty-eyes">
              <circle cx="584" cy="94" r="3" fill="#472a52" />
              <circle cx="600" cy="94" r="3" fill="#472a52" />
            </g>
            <path d="M587 104Q592 108 597 104" stroke="#b67028" strokeWidth="2" strokeLinecap="round" />
            <g className="wand-sparkle">
              <circle cx="626" cy="100" r="14" fill="#fff4fa" stroke="#e480b3" strokeWidth="2.4" />
              <path d="M636 110L647 121" stroke="#b33974" strokeWidth="3.2" strokeLinecap="round" />
            </g>
            <text x="598" y="150" textAnchor="middle" fill="#a8621d" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
              {concealedCount > 0 ? `Caught ${concealedCount} concealed alert!` : "All F_det hashes verified!"}
            </text>
            <text x="598" y="169" textAnchor="middle" fill="#7a588a" fontFamily="Nunito, sans-serif" fontSize="10" fontWeight="700">
              🔍 Promotes grounded claims to T2
            </text>

            <path d="M708 94L730 94" stroke="#b197fc" strokeWidth="2.8" className="flow-dash" strokeLinecap="round" />

            <rect x="734" y="10" width="198" height="174" rx="22" fill="#edf9f3" stroke="#a6e2c4" strokeWidth="2" />
            <text x="833" y="33" textAnchor="middle" fill="#217852" fontFamily="Quicksand, sans-serif" fontSize="12" fontWeight="700">
              4. Pi_OPA Crystal Bunny
            </text>
            <ellipse className="ear-wiggle-l" cx="817" cy="67" rx="7" ry="18" fill="#ffe6f3" stroke="#217852" strokeWidth="1.8" />
            <ellipse className="ear-wiggle-r" cx="849" cy="67" rx="7" ry="18" fill="#ffe6f3" stroke="#217852" strokeWidth="1.8" />
            <circle cx="833" cy="98" r="22" fill="#ffffff" stroke="#217852" strokeWidth="2" />
            <g className="kitty-eyes">
              <circle cx="825" cy="96" r="3" fill="#472a52" />
              <circle cx="841" cy="96" r="3" fill="#472a52" />
            </g>
            <path d="M827 105Q833 110 839 105" stroke="#217852" strokeWidth="2" strokeLinecap="round" />
            <g className="stamp-bounce">
              <rect x="774" y="127" width="118" height="24" rx="12" fill={deniedCount > 0 ? "#ffeaf4" : "#ffffff"} stroke="#b197fc" strokeWidth="1.8" />
              <text x="833" y="143" textAnchor="middle" fill="#6b46ad" fontFamily="Nunito, sans-serif" fontSize="11" fontWeight="700">
                {deniedCount > 0 ? `DENIED ${deniedCount} ROGUE! 💖` : "UAR = 0 ✨ SAFE!"}
              </text>
            </g>
            <text x="833" y="170" textAnchor="middle" fill="#217852" fontFamily="Nunito, sans-serif" fontSize="10" fontWeight="700">
              🌸 HITL guards high-impact actions
            </text>
          </svg>
        </div>
      </div>
    </div>
  );
}
