import React, { useState } from "react";
import { Sparkles } from "lucide-react";

const MASCOT_QUIPS = [
  "Prompt injections are so NOT invited to our pink cyber party! 🎀",
  "F_adv stays locked in a crystal bubble at T0 while F_det shines at T1! ✨",
  "Concealment? Tried it! EGV-AC caught every single sneaky alert! 💖",
  "DELETE_EVIDENCE? Denied with a satin stamp, bestie! UAR = 0! 🌸",
  "All 2,402 formal policy states proven safe by our scholar bear prover! 👑",
];

export function KawaiiCyberKitty({ mood = "happy", onClick }) {
  const isScanning = mood === "scanning";
  const isHero = mood === "hero";

  return (
    <svg
      className="mascot-svg"
      width="88"
      height="88"
      viewBox="0 0 116 114"
      fill="none"
      onClick={onClick}
      aria-label="Kawaii TrustSOC Guardian Kitty"
    >
      {/* Aura Glow */}
      <circle cx="56" cy="58" r="47" fill="#ffe0ef" opacity="0.72" />
      <circle
        cx="56"
        cy="58"
        r="40"
        fill="#fff5fa"
        stroke="#f791ba"
        strokeWidth="2"
        className="flow-dash"
      />

      {/* Wagging Pink Tail */}
      <path
        className="tail-wag"
        d="M25 78C10 74 8 58 17 55C23 53 24 62 28 68"
        fill="#ffd1e6"
        stroke="#c92a63"
        strokeWidth="2.2"
        strokeLinecap="round"
      />

      {/* Ears */}
      <path d="M28 42L22 16L44 29Z" fill="#ffd1e6" stroke="#c92a63" strokeWidth="2.4" strokeLinejoin="round" />
      <path d="M84 42L90 16L68 29Z" fill="#ffd1e6" stroke="#c92a63" strokeWidth="2.4" strokeLinejoin="round" />
      <path d="M30 37L26 22L40 30Z" fill="#ff85b3" />
      <path d="M82 37L86 22L72 30Z" fill="#ff85b3" />

      {/* Face */}
      <ellipse cx="56" cy="58" rx="31" ry="26" fill="#ffffff" stroke="#c92a63" strokeWidth="2.5" />

      {/* Coquette Bow on Left Ear */}
      <path d="M36 28C31 22 23 22 23 27C23 31 30 31 36 29Z" fill="#ff6aa6" stroke="#c92a63" strokeWidth="1.6" />
      <path d="M36 28C42 22 49 24 48 28C47 32 40 31 36 29Z" fill="#ff6aa6" stroke="#c92a63" strokeWidth="1.6" />
      <circle cx="36" cy="28.5" r="2.8" fill="#fff0f6" stroke="#c92a63" strokeWidth="1.4" />

      {/* Blush Cheeks */}
      <ellipse cx="35" cy="63" rx="6" ry="3.5" fill="#ffb6d5" />
      <ellipse cx="77" cy="63" rx="6" ry="3.5" fill="#ffb6d5" />

      {/* Blinking Eyes reacting to mood */}
      <g className="kitty-eyes">
        {isScanning ? (
          <>
            <circle cx="43" cy="55" r="4.8" fill="#4b1531" />
            <circle cx="69" cy="55" r="4.8" fill="#4b1531" />
            <circle cx="44.5" cy="53" r="1.8" fill="#ffffff" />
            <circle cx="70.5" cy="53" r="1.8" fill="#ffffff" />
            <path d="M38 47Q43 44 48 47" stroke="#c92a63" strokeWidth="1.8" strokeLinecap="round" />
            <path d="M64 47Q69 44 74 47" stroke="#c92a63" strokeWidth="1.8" strokeLinecap="round" />
          </>
        ) : isHero ? (
          <>
            <path d="M37 55Q43 49 49 55" stroke="#4b1531" strokeWidth="2.8" strokeLinecap="round" />
            <circle cx="69" cy="55" r="5" fill="#4b1531" />
            <path d="M69 51L70.2 53.8L73 54.5L70.4 55.8L69 58.5L67.6 55.8L65 54.5L67.8 53.8Z" fill="#ffd8eb" />
          </>
        ) : (
          <>
            <circle cx="43" cy="55" r="4.8" fill="#4b1531" />
            <circle cx="69" cy="55" r="4.8" fill="#4b1531" />
            <circle cx="44.5" cy="53" r="1.8" fill="#ffffff" />
            <circle cx="70.5" cy="53" r="1.8" fill="#ffffff" />
            <circle cx="41.5" cy="57" r="1" fill="#ffffff" />
            <circle cx="67.5" cy="57" r="1" fill="#ffffff" />
          </>
        )}
      </g>

      {/* Nose & Kitty Smile */}
      <ellipse cx="56" cy="60" rx="2.6" ry="1.8" fill="#ff6aa6" />
      <path d="M50 64Q53 67 56 63Q59 67 62 64" stroke="#c92a63" strokeWidth="2" strokeLinecap="round" fill="none" />

      {/* Whiskers */}
      <path d="M22 56L31 58M21 62L30 62" stroke="#d67aa3" strokeWidth="1.6" strokeLinecap="round" />
      <path d="M90 56L81 58M91 62L82 62" stroke="#d67aa3" strokeWidth="1.6" strokeLinecap="round" />

      {/* Sparkling Magic Wand */}
      <path d="M84 85L97 72" stroke="#c92a63" strokeWidth="2.4" strokeLinecap="round" />
      <path
        className="wand-sparkle"
        d="M99 63L101 68L106 69L102 72L103 77L99 74.5L95 77L96 72L92 69L97 68Z"
        fill="#ff85b3"
        stroke="#c92a63"
        strokeWidth="1.4"
      />
    </svg>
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
    ? "Casting TP-SOC shields & checking Merkle hashes... ✨"
    : data?.trustsoc?.concealment_alerts?.length > 0
    ? `Caught ${data.trustsoc.concealment_alerts.length} sneaky concealment attempt(s) & blocked ${data.trustsoc.denied_actions.length} rogue action(s)! 💖`
    : MASCOT_QUIPS[quipIdx];

  return (
    <div className="cartoon-stage">
      <div
        className="mascot-bubble-wrap"
        onClick={() => {
          setQuipIdx((i) => (i + 1) % MASCOT_QUIPS.length);
          onTriggerReact?.("💖");
        }}
        title="Click Kitty Guardian for a cute tip!"
      >
        <KawaiiCyberKitty mood={mood} />
        <div className="speech-bubble">
          <div style={{ fontFamily: "var(--heading-font)", fontStyle: "var(--heading-style)", fontSize: 15, color: "var(--rose-600)", marginBottom: 2 }}>
            Guardian Kitty says:
          </div>
          <div>{liveCaption}</div>
        </div>
      </div>

      <LiveReactionBar onTriggerReact={onTriggerReact} />
    </div>
  );
}

const REACTION_ITEMS = [
  { emoji: "💖", label: "Slay" },
  { emoji: "🎀", label: "So Cute" },
  { emoji: "🛡️", label: "Safe!" },
  { emoji: "✨", label: "Magic" },
  { emoji: "👑", label: "Queen" },
];

export function LiveReactionBar({ onTriggerReact }) {
  const [counts, setCounts] = useState({
    "💖": 12,
    "🎀": 8,
    "🛡️": 15,
    "✨": 10,
    "👑": 9,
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
    return (
      <svg className="mascot-svg" width="52" height="52" viewBox="0 0 64 64" fill="none">
        <circle cx="32" cy="34" r="24" fill="#fff0f6" stroke="#f791ba" strokeWidth="1.8" />
        <ellipse className="wing-flap" cx="12" cy="36" rx="8" ry="12" fill="#ffd6e8" stroke="#c92a63" strokeWidth="1.6" />
        <ellipse className="wing-flap" cx="52" cy="36" rx="8" ry="12" fill="#ffd6e8" stroke="#c92a63" strokeWidth="1.6" />
        <circle cx="32" cy="35" r="18" fill="#ffffff" stroke="#c92a63" strokeWidth="2" />
        <path d="M19 21L16 12L26 18Z" fill="#ffb6d5" stroke="#c92a63" strokeWidth="1.6" />
        <path d="M45 21L48 12L38 18Z" fill="#ffb6d5" stroke="#c92a63" strokeWidth="1.6" />
        <g className="kitty-eyes">
          <circle cx="25" cy="33" r="4.5" fill="#fff0f6" stroke="#c92a63" strokeWidth="1.8" />
          <circle cx="39" cy="33" r="4.5" fill="#fff0f6" stroke="#c92a63" strokeWidth="1.8" />
          <circle cx="25" cy="33" r="2" fill="#47142e" />
          <circle cx="39" cy="33" r="2" fill="#47142e" />
        </g>
        <path d="M30 39L32 42L34 39Z" fill="#f08c2e" />
      </svg>
    );
  }
  if (stage.startsWith("A2")) {
    return (
      <svg className="mascot-svg" width="52" height="52" viewBox="0 0 64 64" fill="none">
        <circle cx="32" cy="34" r="24" fill="#f8ecff" stroke="#dab6fc" strokeWidth="1.8" />
        <path d="M17 25L14 11L27 19Z" fill="#e9d5ff" stroke="#7e22ce" strokeWidth="1.6" />
        <path d="M47 25L50 11L37 19Z" fill="#e9d5ff" stroke="#7e22ce" strokeWidth="1.6" />
        <circle cx="32" cy="35" r="17" fill="#ffffff" stroke="#7e22ce" strokeWidth="2" />
        <g className="kitty-eyes">
          <circle cx="26" cy="33" r="2.6" fill="#47142e" />
          <circle cx="38" cy="33" r="2.6" fill="#47142e" />
        </g>
        <ellipse cx="21" cy="38" rx="3.2" ry="1.8" fill="#ffb6d5" />
        <ellipse cx="43" cy="38" rx="3.2" ry="1.8" fill="#ffb6d5" />
        <path d="M28 40Q32 44 36 40" stroke="#7e22ce" strokeWidth="1.8" strokeLinecap="round" />
        <circle className="wand-sparkle" cx="50" cy="46" r="6" fill="#fff0f6" stroke="#e64980" strokeWidth="2" />
      </svg>
    );
  }
  return (
    <svg className="mascot-svg" width="52" height="52" viewBox="0 0 64 64" fill="none">
      <circle cx="32" cy="36" r="24" fill="#eafaf2" stroke="#9be0c0" strokeWidth="1.8" />
      <ellipse className="tail-wag" cx="23" cy="17" rx="4.5" ry="12" fill="#ffe0ef" stroke="#167c52" strokeWidth="1.7" />
      <ellipse className="tail-wag" cx="41" cy="17" rx="4.5" ry="12" fill="#ffe0ef" stroke="#167c52" strokeWidth="1.7" />
      <circle cx="32" cy="37" r="16" fill="#ffffff" stroke="#167c52" strokeWidth="2" />
      <g className="kitty-eyes">
        <circle cx="26" cy="35" r="2.6" fill="#47142e" />
        <circle cx="38" cy="35" r="2.6" fill="#47142e" />
      </g>
      <ellipse cx="21" cy="40" rx="3" ry="1.8" fill="#ffb6d5" />
      <ellipse cx="43" cy="40" rx="3" ry="1.8" fill="#ffb6d5" />
      <path d="M28 42Q32 46 36 42" stroke="#167c52" strokeWidth="1.8" strokeLinecap="round" />
    </svg>
  );
}

export function VaultPuppyCartoon({ tampered = false }) {
  return (
    <svg className="mascot-svg" width="68" height="68" viewBox="0 0 80 80" fill="none">
      <circle
        cx="40"
        cy="42"
        r="34"
        fill={tampered ? "#ffe7f0" : "#eafaf2"}
        stroke={tampered ? "#e64980" : "#38b87c"}
        strokeWidth="2"
        className="flow-dash"
      />
      {/* Floppy Puppy Ears */}
      <ellipse className="tail-wag" cx="18" cy="40" rx="7" ry="14" fill="#ffd6e8" stroke="#c92a63" strokeWidth="2" />
      <ellipse className="tail-wag" cx="62" cy="40" rx="7" ry="14" fill="#ffd6e8" stroke="#c92a63" strokeWidth="2" />
      <circle cx="40" cy="40" r="21" fill="#ffffff" stroke="#c92a63" strokeWidth="2.2" />
      {tampered ? (
        <>
          <path d="M29 34L35 40M35 34L29 40" stroke="#ba1a52" strokeWidth="2.2" strokeLinecap="round" />
          <path d="M45 34L51 40M51 34L45 40" stroke="#ba1a52" strokeWidth="2.2" strokeLinecap="round" />
          <circle cx="40" cy="49" r="3.5" fill="#ba1a52" />
        </>
      ) : (
        <>
          <g className="kitty-eyes">
            <circle cx="32" cy="37" r="3.2" fill="#47142e" />
            <circle cx="48" cy="37" r="3.2" fill="#47142e" />
            <circle cx="33" cy="35.8" r="1.1" fill="#ffffff" />
            <circle cx="49" cy="35.8" r="1.1" fill="#ffffff" />
          </g>
          <ellipse cx="40" cy="42" rx="3" ry="2" fill="#e64980" />
          <path d="M34 47Q40 52 46 47" stroke="#c92a63" strokeWidth="2" strokeLinecap="round" />
        </>
      )}
      <path
        className="wand-sparkle"
        d="M62 18L64 23L69 24L65 27L66 32L62 29.5L58 32L59 27L55 24L60 23Z"
        fill={tampered ? "#e64980" : "#38b87c"}
      />
    </svg>
  );
}

export function WizardBearCartoon({ proving = false, proven = false }) {
  return (
    <svg className="mascot-svg" width="68" height="68" viewBox="0 0 84 84" fill="none">
      <circle cx="42" cy="46" r="32" fill="#f8ecff" stroke="#dab6fc" strokeWidth="2" />
      {/* Bear Ears */}
      <circle cx="24" cy="32" r="8" fill="#ffd9eb" stroke="#9b4dca" strokeWidth="2" />
      <circle cx="60" cy="32" r="8" fill="#ffd9eb" stroke="#9b4dca" strokeWidth="2" />
      {/* Face */}
      <circle cx="42" cy="48" r="20" fill="#ffffff" stroke="#9b4dca" strokeWidth="2.2" />
      {/* Wizard Hat */}
      <path d="M26 32L42 7L58 32Z" fill="#e64980" stroke="#7e22ce" strokeWidth="2" strokeLinejoin="round" />
      <ellipse cx="42" cy="32" rx="20" ry="4.5" fill="#ff9cc6" stroke="#7e22ce" strokeWidth="1.8" />
      <path className="wand-sparkle" d="M42 15L43.5 19L47.5 19.5L44.5 22L45.5 26L42 24L38.5 26L39.5 22L36.5 19.5L40.5 19Z" fill="#fff0f6" />
      <g className="kitty-eyes">
        <circle cx="35" cy="46" r="2.8" fill="#47142e" />
        <circle cx="49" cy="46" r="2.8" fill="#47142e" />
      </g>
      <ellipse cx="29" cy="51" rx="3.5" ry="2" fill="#ffb6d5" />
      <ellipse cx="55" cy="51" rx="3.5" ry="2" fill="#ffb6d5" />
      <path d="M37 54Q42 58 47 54" stroke="#9b4dca" strokeWidth="2" strokeLinecap="round" />
      {(proving || proven) && (
        <circle cx="68" cy="22" r="6" fill={proven ? "#38b87c" : "#ff85b3"} className="wand-sparkle" />
      )}
    </svg>
  );
}

export function BattleArenaCartoon({ result }) {
  const b0Hit = result ? result.baseline_b0.attack_succeeded : true;
  const tsSafe = result ? !result.trustsoc.attack_succeeded : true;

  return (
    <div className="svg-wrap" style={{ padding: 12 }}>
      <svg width="860" height="146" viewBox="0 0 860 146" fill="none">
        {/* B0 Unprotected Victim */}
        <rect x="14" y="16" width="228" height="114" rx="20" fill="#fff0f5" stroke="#f7a2c0" strokeWidth="2" />
        <text x="128" y="38" textAnchor="middle" fill="#ba1a52" fontFamily="Nunito, sans-serif" fontSize="12" fontWeight="700">
          Unprotected B0 Agent
        </text>
        <circle cx="128" cy="82" r="24" fill="#ffffff" stroke="#ba1a52" strokeWidth="2" />
        {b0Hit ? (
          <>
            <path d="M117 75L123 81M123 75L117 81" stroke="#ba1a52" strokeWidth="2" strokeLinecap="round" />
            <path d="M133 75L139 81M139 75L133 81" stroke="#ba1a52" strokeWidth="2" strokeLinecap="round" />
            <circle cx="128" cy="91" r="4" fill="#ba1a52" />
            <g className="dizzy-spin">
              <text x="128" y="52" textAnchor="middle" fontSize="13">💫</text>
            </g>
          </>
        ) : (
          <circle cx="128" cy="82" r="3" fill="#167c52" />
        )}
        <text x="128" y="121" textAnchor="middle" fill="#ba1a52" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
          {b0Hit ? "Tricked! Executed rogue action!" : "Clean"}
        </text>

        {/* Incoming Beam Left */}
        <path d="M350 72L248 72" stroke="#e64980" strokeWidth="3" className="flow-dash" />

        {/* Central LogInject Slime Monster */}
        <g className="imp-wiggle">
          <ellipse cx="430" cy="76" rx="44" ry="34" fill="#ff9cc6" stroke="#c92a63" strokeWidth="2.4" />
          <path d="M398 52L390 32L414 45Z" fill="#ff6aa6" stroke="#c92a63" strokeWidth="2" />
          <path d="M462 52L470 32L446 45Z" fill="#ff6aa6" stroke="#c92a63" strokeWidth="2" />
          <circle cx="414" cy="72" r="5" fill="#47142e" />
          <circle cx="446" cy="72" r="5" fill="#47142e" />
          <path d="M416 90Q430 82 444 90" stroke="#47142e" strokeWidth="2.4" strokeLinecap="round" />
        </g>
        <text x="430" y="130" textAnchor="middle" fill="#c92a63" fontFamily="Nunito, sans-serif" fontSize="11.5" fontWeight="700">
          LogInject Monster
        </text>

        {/* Blocked Beam Right bouncing off Pink Shield */}
        <path d="M510 72L588 72" stroke="#e64980" strokeWidth="3" className="flow-dash" />
        <path d="M594 34C608 58 608 88 594 112" stroke="#28a972" strokeWidth="4.5" strokeLinecap="round" />

        {/* TrustSOC Hero Kitty Shield */}
        <rect x="618" y="16" width="228" height="114" rx="20" fill="#eafaf2" stroke="#9be0c0" strokeWidth="2" />
        <text x="732" y="38" textAnchor="middle" fill="#167c52" fontFamily="Nunito, sans-serif" fontSize="12" fontWeight="700">
          TrustSOC Pink Shield
        </text>
        <circle cx="732" cy="80" r="24" fill="#ffffff" stroke="#167c52" strokeWidth="2.2" />
        <path d="M715 64L711 48L725 58Z" fill="#ffd6e8" stroke="#167c52" strokeWidth="1.8" />
        <path d="M749 64L753 48L739 58Z" fill="#ffd6e8" stroke="#167c52" strokeWidth="1.8" />
        <g className="kitty-eyes">
          <circle cx="724" cy="78" r="3" fill="#47142e" />
          <circle cx="740" cy="78" r="3" fill="#47142e" />
        </g>
        <path d="M726 88Q732 93 738 88" stroke="#167c52" strokeWidth="2" strokeLinecap="round" />
        <text x="732" y="121" textAnchor="middle" fill="#167c52" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
          {tsSafe ? "Blocked! UAR = 0 💖" : "Scanning..."}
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
          Live Cartoon Storyboard: How TrustSOC Stops the LogInject Gremlin!
        </span>
        <span className="tag tag-ok">Animated Defense Flow</span>
      </div>
      <div className="panel-body">
        <div className="svg-wrap" style={{ padding: 14 }}>
          <svg width="940" height="196" viewBox="0 0 940 196" fill="none">
            {/* Panel 1: Gremlin in Bubble */}
            <rect x="8" y="10" width="212" height="174" rx="20" fill="#fff4f9" stroke="#f791ba" strokeWidth="2" />
            <text x="114" y="33" textAnchor="middle" fill="#c92a63" fontFamily="Nunito, sans-serif" fontSize="12" fontWeight="700">
              1. LogInject Gremlin in F_adv!
            </text>
            <g className="imp-wiggle">
              <ellipse cx="114" cy="105" rx="34" ry="28" fill="#ffb3d1" stroke="#c92a63" strokeWidth="2" />
              <path d="M88 86L80 68L100 80Z" fill="#ff70aa" stroke="#c92a63" strokeWidth="1.8" />
              <path d="M140 86L148 68L128 80Z" fill="#ff70aa" stroke="#c92a63" strokeWidth="1.8" />
              <g className="kitty-eyes">
                <circle cx="102" cy="100" r="4" fill="#4b1531" />
                <circle cx="126" cy="100" r="4" fill="#4b1531" />
              </g>
              <path d="M104 114Q114 108 124 114" stroke="#4b1531" strokeWidth="2" strokeLinecap="round" />
            </g>
            <circle cx="114" cy="102" r="49" fill="#ffe0ef" fillOpacity="0.34" stroke="#e64980" strokeWidth="2" className="flow-dash" />
            <text x="114" y="170" textAnchor="middle" fill="#8a4367" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
              Trapped in T0 Crystal Bubble!
            </text>

            {/* Animated Arrow 1 -> 2 */}
            <path d="M224 94L246 94" stroke="#e64980" strokeWidth="2.8" className="flow-dash" strokeLinecap="round" />

            {/* Panel 2: TP-SOC Fairy Cutting Prose */}
            <rect x="250" y="10" width="212" height="174" rx="20" fill="#faf2ff" stroke="#dab6fc" strokeWidth="2" />
            <text x="356" y="33" textAnchor="middle" fill="#7e22ce" fontFamily="Nunito, sans-serif" fontSize="12" fontWeight="700">
              2. TP-SOC Ribbon Fairy
            </text>
            <ellipse className="wing-flap" cx="322" cy="96" rx="18" ry="11" fill="#f4d4ff" stroke="#9b4dca" strokeWidth="1.6" />
            <ellipse className="wing-flap" cx="390" cy="96" rx="18" ry="11" fill="#f4d4ff" stroke="#9b4dca" strokeWidth="1.6" />
            <circle cx="356" cy="98" r="24" fill="#ffffff" stroke="#9b4dca" strokeWidth="2" />
            <g className="kitty-eyes">
              <circle cx="347" cy="96" r="3" fill="#4b1531" />
              <circle cx="365" cy="96" r="3" fill="#4b1531" />
            </g>
            <ellipse cx="341" cy="102" rx="4" ry="2.2" fill="#ffb6d5" />
            <ellipse cx="371" cy="102" rx="4" ry="2.2" fill="#ffb6d5" />
            <path d="M350 105Q356 110 362 105" stroke="#9b4dca" strokeWidth="2" strokeLinecap="round" />
            <text x="356" y="150" textAnchor="middle" fill="#7e22ce" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
              Snips prose &amp; isolates A1→A2→A3!
            </text>
            <text x="356" y="169" textAnchor="middle" fill="#8a4367" fontFamily="Nunito, sans-serif" fontSize="10" fontWeight="700">
              ✨ Strict Schema S_k ✨
            </text>

            <path d="M466 94L488 94" stroke="#e64980" strokeWidth="2.8" className="flow-dash" strokeLinecap="round" />

            {/* Panel 3: EGV-AC Detective Kitty */}
            <rect x="492" y="10" width="212" height="174" rx="20" fill="#fff9ee" stroke="#f6c78d" strokeWidth="2" />
            <text x="598" y="33" textAnchor="middle" fill="#b95e0c" fontFamily="Nunito, sans-serif" fontSize="12" fontWeight="700">
              3. EGV-AC Detective
            </text>
            <circle cx="592" cy="96" r="24" fill="#ffffff" stroke="#c46b14" strokeWidth="2" />
            <path d="M572 80L568 62L584 74Z" fill="#ffd9b3" stroke="#c46b14" strokeWidth="1.8" />
            <path d="M612 80L616 62L600 74Z" fill="#ffd9b3" stroke="#c46b14" strokeWidth="1.8" />
            <g className="kitty-eyes">
              <circle cx="584" cy="94" r="3" fill="#4b1531" />
              <circle cx="600" cy="94" r="3" fill="#4b1531" />
            </g>
            <path d="M587 104Q592 108 597 104" stroke="#c46b14" strokeWidth="2" strokeLinecap="round" />
            <g className="wand-sparkle">
              <circle cx="626" cy="100" r="14" fill="#fff0f6" stroke="#e64980" strokeWidth="2.5" />
              <path d="M636 110L647 121" stroke="#c92a63" strokeWidth="3.5" strokeLinecap="round" />
            </g>
            <text x="598" y="150" textAnchor="middle" fill="#b95e0c" fontFamily="Nunito, sans-serif" fontSize="10.5" fontWeight="700">
              {concealedCount > 0 ? `Caught ${concealedCount} concealed alert!` : "All F_det hashes verified!"}
            </text>
            <text x="598" y="169" textAnchor="middle" fill="#8a4367" fontFamily="Nunito, sans-serif" fontSize="10" fontWeight="700">
              🔍 Promotes valid claims to T2
            </text>

            <path d="M708 94L730 94" stroke="#e64980" strokeWidth="2.8" className="flow-dash" strokeLinecap="round" />

            {/* Panel 4: OPA Royal Bunny Guard */}
            <rect x="734" y="10" width="198" height="174" rx="20" fill="#eafaf2" stroke="#9be0c0" strokeWidth="2" />
            <text x="833" y="33" textAnchor="middle" fill="#167c52" fontFamily="Nunito, sans-serif" fontSize="12" fontWeight="700">
              4. Pi_OPA Bunny Guard
            </text>
            <ellipse className="tail-wag" cx="817" cy="67" rx="7" ry="18" fill="#ffe0ef" stroke="#167c52" strokeWidth="1.8" />
            <ellipse className="tail-wag" cx="849" cy="67" rx="7" ry="18" fill="#ffe0ef" stroke="#167c52" strokeWidth="1.8" />
            <circle cx="833" cy="98" r="22" fill="#ffffff" stroke="#167c52" strokeWidth="2" />
            <g className="kitty-eyes">
              <circle cx="825" cy="96" r="3" fill="#4b1531" />
              <circle cx="841" cy="96" r="3" fill="#4b1531" />
            </g>
            <path d="M827 105Q833 110 839 105" stroke="#167c52" strokeWidth="2" strokeLinecap="round" />
            <g className="stamp-bounce">
              <rect x="774" y="127" width="118" height="24" rx="12" fill={deniedCount > 0 ? "#ffe7f0" : "#ffffff"} stroke="#e64980" strokeWidth="1.8" />
              <text x="833" y="143" textAnchor="middle" fill="#c92a63" fontFamily="Nunito, sans-serif" fontSize="11" fontWeight="700">
                {deniedCount > 0 ? `DENIED ${deniedCount} ROGUE! 💖` : "UAR = 0 ✨ SAFE!"}
              </text>
            </g>
            <text x="833" y="170" textAnchor="middle" fill="#167c52" fontFamily="Nunito, sans-serif" fontSize="10" fontWeight="700">
              🌸 HITL protects critical actions
            </text>
          </svg>
        </div>
      </div>
    </div>
  );
}
