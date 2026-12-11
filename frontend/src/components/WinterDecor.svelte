<script>
  export let loginScreen = false;

  const bulbColors = ['#ffd166', '#ff5d73', '#64d2ff', '#5ee6a8', '#ffb74d'];
  const bulbs = Array.from({ length: 18 }, (_, i) => {
    const t = (i + 0.5) / 18;
    const leftPct = (t * 100).toFixed(2);
    // Match the 4 gentle swag arcs of the wire: y between 8px and 22px
    const arcPos = (t * 4) % 1;
    const sag = 4 * arcPos * (1 - arcPos); // 0 at peaks, 1 at center of each swag
    const topPx = (7 + sag * 15).toFixed(1);
    const tiltDeg = ((0.5 - arcPos) * 14).toFixed(1);
    return {
      leftPct,
      topPx,
      tiltDeg,
      color: bulbColors[i % bulbColors.length],
      delay: ((i % 5) * 0.48).toFixed(2),
    };
  });

  const flakes = Array.from({ length: 28 }, (_, i) => ({
    left: ((i * 3.7 + (i % 3) * 1.9) % 98 + 1).toFixed(1),
    staticY: ((i * 17 + 9) % 88 + 6).toFixed(1),
    size: 4 + (i % 4) * 2.4,
    duration: (9 + (i % 6) * 2.3).toFixed(1),
    delay: (-((i * 1.37) % 14)).toFixed(2),
    drift: ((i % 2 === 0 ? 1 : -1) * (14 + (i % 4) * 8)),
    opacity: (0.24 + (i % 4) * 0.08).toFixed(2),
    crystal: i % 3 === 0,
  }));
</script>

<div class="winter-decor" aria-hidden="true">
  <div class="winter-garland">
    <!-- Only the thin cord scales with width; bulbs stay true-aspect CSS teardrops -->
    <svg viewBox="0 0 1000 32" preserveAspectRatio="none" class="garland-wire">
      <path
        d="M0 7 Q125 31 250 7 Q375 31 500 7 Q625 31 750 7 Q875 31 1000 7"
        fill="none"
        stroke="#2a4f47"
        stroke-width="1.6"
        vector-effect="non-scaling-stroke"
        opacity="0.9"
      />
    </svg>
    {#each bulbs as b}
      <span
        class="garland-bulb"
        style="left:{b.leftPct}%; top:{b.topPx}px; --bulb-color:{b.color}; --bulb-delay:{b.delay}s; --bulb-tilt:{b.tiltDeg}deg;"
      >
        <span class="bulb-cap"></span>
        <span class="bulb-glass"></span>
      </span>
    {/each}
  </div>

  <div class="winter-snow">
    {#each flakes as f}
      <span
        class="snowflake"
        class:crystal={f.crystal}
        style="left:{f.left}%; --static-y:{f.staticY}vh; --size:{f.size}px; --dur:{f.duration}s; --delay:{f.delay}s; --drift:{f.drift}px; --alpha:{f.opacity};"
      >{f.crystal ? '❄' : ''}</span>
    {/each}
  </div>

  {#if loginScreen}
    <div class="winter-scene winter-scene-left">
      <svg viewBox="0 0 210 132" fill="none" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <linearGradient id="wl-hill-back" x1="0" y1="92" x2="0" y2="132" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#1b375c" stop-opacity="0.72"/>
            <stop offset="100%" stop-color="#0b1526" stop-opacity="0"/>
          </linearGradient>
          <linearGradient id="wl-snow" x1="0" y1="104" x2="0" y2="132" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#eef7ff" stop-opacity="0.95"/>
            <stop offset="68%" stop-color="#b9dcf6" stop-opacity="0.88"/>
            <stop offset="100%" stop-color="#7eb3dc" stop-opacity="0.35"/>
          </linearGradient>
          <radialGradient id="wl-snowman" cx="38%" cy="32%" r="68%">
            <stop offset="0%" stop-color="#ffffff"/>
            <stop offset="72%" stop-color="#dcedfb"/>
            <stop offset="100%" stop-color="#a5cbe9"/>
          </radialGradient>
        </defs>
        <!-- Distant snow drift -->
        <path d="M0 106 Q54 84 116 102 T210 112 L210 132 L0 132 Z" fill="url(#wl-hill-back)"/>
        <!-- Small pine left -->
        <rect x="28" y="96" width="6" height="14" rx="2" fill="#5b3b29"/>
        <path d="M31 46 L11 82 L51 82 Z" fill="#175243"/>
        <path d="M31 62 L8 100 L54 100 Z" fill="#144538"/>
        <path d="M31 46 L21 63 Q27 66 32 62 Q36 66 41 63 Z" fill="#eef7ff"/>
        <path d="M20 79 Q26 84 32 80 Q38 84 44 80 L47 82 L15 82 Z" fill="#d9eefc"/>
        <!-- Main spruce -->
        <rect x="74" y="94" width="8" height="18" rx="2" fill="#5b3b29"/>
        <path d="M78 24 L54 58 L102 58 Z" fill="#237c62"/>
        <path d="M78 44 L48 80 L108 80 Z" fill="#1b6752"/>
        <path d="M78 64 L42 102 L114 102 Z" fill="#145040"/>
        <path d="M78 24 L65 42 Q71 46 78 42 Q84 46 91 42 Z" fill="#f3faff"/>
        <path d="M58 58 Q68 64 78 59 Q88 64 98 58 L95 54 Q85 59 78 55 Q69 59 61 54 Z" fill="#e4f3ff"/>
        <path d="M50 80 Q64 86 78 80 Q92 86 106 80 L102 76 Q90 81 78 76 Q66 81 54 76 Z" fill="#d9eefc"/>
        <!-- Star -->
        <path class="tree-star" d="M78 13 L80.4 18.8 L86.6 19.3 L81.8 23.3 L83.3 29.4 L78 26.1 L72.7 29.4 L74.2 23.3 L69.4 19.3 L75.6 18.8 Z" fill="#ffd166"/>
        <!-- Ornaments -->
        <circle class="tree-light" cx="69" cy="52" r="2.6" fill="#ff5d73"/>
        <circle class="tree-light d2" cx="87" cy="64" r="2.6" fill="#ffd166"/>
        <circle class="tree-light d3" cx="66" cy="76" r="2.7" fill="#64d2ff"/>
        <circle class="tree-light d1" cx="90" cy="88" r="2.8" fill="#ff5d73"/>
        <circle class="tree-light d2" cx="63" cy="92" r="2.5" fill="#5ee6a8"/>
        <!-- Mini snowman in beanie -->
        <ellipse cx="144" cy="113" rx="16" ry="4" fill="#7aa6cc" opacity="0.35"/>
        <circle cx="144" cy="99" r="15" fill="url(#wl-snowman)"/>
        <circle cx="144" cy="77" r="10.5" fill="url(#wl-snowman)"/>
        <!-- Beanie -->
        <path d="M134 73 C135 61 153 61 154 73 Z" fill="#e64a5f"/>
        <rect x="132.5" y="71" width="23" height="4.5" rx="2.2" fill="#f4faff"/>
        <circle cx="144" cy="61" r="3.6" fill="#f4faff"/>
        <!-- Scarf -->
        <rect x="135" y="85.5" width="18" height="4.5" rx="2.2" fill="#38bdf8"/>
        <path d="M148 89 L153 101 L147.5 102 L144.5 90 Z" fill="#38bdf8"/>
        <!-- Face & buttons -->
        <circle cx="140.5" cy="76" r="1.4" fill="#14213d"/>
        <circle cx="147.5" cy="76" r="1.4" fill="#14213d"/>
        <path d="M144 78.2 L152 79.8 L144 81.2 Z" fill="#ff8a3d"/>
        <circle cx="141" cy="82.8" r="0.9" fill="#1e314d"/>
        <circle cx="144" cy="83.6" r="0.9" fill="#1e314d"/>
        <circle cx="147" cy="82.8" r="0.9" fill="#1e314d"/>
        <circle cx="144" cy="95.5" r="1.5" fill="#1b304f"/>
        <circle cx="144" cy="102" r="1.5" fill="#1b304f"/>
        <!-- Twig arms -->
        <path d="M130 96 L118 89 M123 92 L121 86" stroke="#6c4936" stroke-width="2" stroke-linecap="round"/>
        <path d="M158 96 L169 88 M164 92 L166 86" stroke="#6c4936" stroke-width="2" stroke-linecap="round"/>
        <!-- Foreground snowbank -->
        <path d="M0 116 Q42 104 94 114 T182 115 Q198 117 210 124 L210 132 L0 132 Z" fill="url(#wl-snow)"/>
      </svg>
    </div>
  {/if}

  <div class="winter-scene winter-scene-right" class:login-mode={loginScreen}>
    <svg viewBox="0 0 264 156" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id="wr-hill-back" x1="0" y1="108" x2="0" y2="156" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#1b3960" stop-opacity="0.72"/>
          <stop offset="100%" stop-color="#0b1526" stop-opacity="0"/>
        </linearGradient>
        <linearGradient id="wr-snow" x1="0" y1="124" x2="0" y2="156" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#f2f9ff" stop-opacity="0.96"/>
          <stop offset="65%" stop-color="#c3e2fa" stop-opacity="0.9"/>
          <stop offset="100%" stop-color="#7eb3dc" stop-opacity="0.35"/>
        </linearGradient>
        <radialGradient id="wr-snowman" cx="36%" cy="30%" r="70%">
          <stop offset="0%" stop-color="#ffffff"/>
          <stop offset="70%" stop-color="#dff0fd"/>
          <stop offset="100%" stop-color="#a3cae8"/>
        </radialGradient>
        <radialGradient id="wr-star-glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#ffd166" stop-opacity="0.75"/>
          <stop offset="100%" stop-color="#ffd166" stop-opacity="0"/>
        </radialGradient>
      </defs>

      <!-- Soft twilight sparkles -->
      <circle class="sky-sparkle" cx="44" cy="36" r="1.6" fill="#d8f3ff"/>
      <circle class="sky-sparkle d2" cx="122" cy="24" r="1.4" fill="#ffd166"/>
      <circle class="sky-sparkle d3" cx="236" cy="32" r="1.7" fill="#d8f3ff"/>

      <!-- Background snow hill -->
      <path d="M8 142 Q76 106 154 118 T264 126 L264 156 L8 156 Z" fill="url(#wr-hill-back)"/>

      <!-- Smaller snowy pine on far right -->
      <rect x="225" y="114" width="6" height="16" rx="2" fill="#593827"/>
      <path d="M228 64 L208 98 L248 98 Z" fill="#185a49"/>
      <path d="M228 82 L204 118 L252 118 Z" fill="#13483b"/>
      <path d="M228 64 L218 81 Q223 85 228 81 Q233 85 238 81 Z" fill="#eef7ff"/>
      <path d="M214 97 Q221 102 228 97 Q235 102 242 97 L239 94 Q234 98 228 94 Q222 98 217 94 Z" fill="#d8eefc"/>

      <!-- Big decorated New Year tree -->
      <circle cx="174" cy="24" r="16" fill="url(#wr-star-glow)"/>
      <rect x="169" y="112" width="10" height="22" rx="2.5" fill="#5e3b28"/>
      <path d="M174 28 L146 66 L202 66 Z" fill="#248066"/>
      <path d="M174 49 L138 92 L210 92 Z" fill="#1b6953"/>
      <path d="M174 72 L130 120 L218 120 Z" fill="#145141"/>
      <!-- Snow drifts on tree boughs -->
      <path d="M174 28 L160 47 Q167 52 174 47 Q181 52 188 47 Z" fill="#f5fbff"/>
      <path d="M150 66 Q162 73 174 67 Q186 73 198 66 L194 61 Q184 67 174 62 Q164 67 154 61 Z" fill="#e5f4ff"/>
      <path d="M142 92 Q158 99 174 93 Q190 99 206 92 L201 87 Q188 93 174 88 Q160 93 147 87 Z" fill="#d9eefc"/>
      <path d="M135 119 Q154 125 174 119 Q194 125 213 119 L208 114 Q192 120 174 115 Q156 120 140 114 Z" fill="#cfe8fa"/>
      <!-- Garland strand on tree -->
      <path d="M156 59 Q174 68 193 60" stroke="#ffd166" stroke-width="1.3" stroke-dasharray="2 3" opacity="0.75"/>
      <path d="M147 84 Q174 96 202 85" stroke="#64d2ff" stroke-width="1.3" stroke-dasharray="2 3" opacity="0.75"/>
      <path d="M138 110 Q174 122 210 110" stroke="#ffd166" stroke-width="1.3" stroke-dasharray="2 3" opacity="0.75"/>
      <!-- Tree star -->
      <path class="tree-star" d="M174 14 L176.8 20.6 L184 21.2 L178.5 25.8 L180.2 32.8 L174 29 L167.8 32.8 L169.5 25.8 L164 21.2 L171.2 20.6 Z" fill="#ffd166"/>
      <!-- Glowing ornaments -->
      <circle class="tree-light" cx="163" cy="57" r="3" fill="#ff5d73"/>
      <circle class="tree-light d2" cx="185" cy="60" r="2.8" fill="#ffd166"/>
      <circle class="tree-light d3" cx="155" cy="82" r="3.1" fill="#64d2ff"/>
      <circle class="tree-light d1" cx="176" cy="85" r="3" fill="#ff5d73"/>
      <circle class="tree-light d2" cx="195" cy="84" r="2.9" fill="#5ee6a8"/>
      <circle class="tree-light d3" cx="148" cy="108" r="3.2" fill="#ffd166"/>
      <circle class="tree-light" cx="169" cy="110" r="3.1" fill="#64d2ff"/>
      <circle class="tree-light d1" cx="192" cy="108" r="3.2" fill="#ff5d73"/>
      <circle class="tree-light d2" cx="206" cy="112" r="2.6" fill="#ffb74d"/>

      <!-- Gift boxes under the tree -->
      <rect x="139" y="121" width="16" height="13" rx="2" fill="#e64a5f"/>
      <rect x="145.5" y="121" width="3" height="13" fill="#ffd166"/>
      <rect x="139" y="126" width="16" height="2.6" fill="#ffd166"/>
      <path d="M147 121 C143 116 141 119 146 121 C151 119 151 116 147 121 Z" fill="#ffd166"/>

      <rect x="193" y="123" width="14" height="11" rx="2" fill="#38bdf8"/>
      <rect x="198.8" y="123" width="2.6" height="11" fill="#f5fbff"/>
      <rect x="193" y="127.2" width="14" height="2.4" fill="#f5fbff"/>

      <!-- Cheerful snowman with top hat & red scarf -->
      <ellipse cx="82" cy="134" rx="22" ry="5" fill="#7aa6cc" opacity="0.38"/>
      <!-- Bottom & middle snowballs -->
      <circle cx="82" cy="116" r="20" fill="url(#wr-snowman)"/>
      <circle cx="82" cy="88" r="14" fill="url(#wr-snowman)"/>
      <!-- Twig arms (left waving!) -->
      <path d="M64 109 L47 96 M53 101 L49 93 M56 103 L47 104" stroke="#6d4935" stroke-width="2.3" stroke-linecap="round"/>
      <path d="M100 109 L115 99 M108 104 L112 96" stroke="#6d4935" stroke-width="2.3" stroke-linecap="round"/>
      <!-- Red knitted scarf -->
      <rect x="69.5" y="98" width="25" height="6" rx="3" fill="#e64a5f"/>
      <path d="M88 103 L94 119 L87 120.5 L83 104 Z" fill="#d63b50"/>
      <path d="M72 100.5 L92 100.5" stroke="#ff95a3" stroke-width="1.1" stroke-dasharray="3 3"/>
      <!-- Coal buttons -->
      <circle cx="82" cy="111.5" r="2" fill="#182b47"/>
      <circle cx="82" cy="119.5" r="2" fill="#182b47"/>
      <!-- Face -->
      <circle cx="77.2" cy="85.8" r="1.8" fill="#14213d"/>
      <circle cx="86.8" cy="85.8" r="1.8" fill="#14213d"/>
      <circle cx="76.7" cy="85.2" r="0.6" fill="#ffffff"/>
      <circle cx="86.3" cy="85.2" r="0.6" fill="#ffffff"/>
      <!-- Rosy cheeks -->
      <circle cx="73.5" cy="89.5" r="2.2" fill="#ff8fa3" opacity="0.45"/>
      <circle cx="90.5" cy="89.5" r="2.2" fill="#ff8fa3" opacity="0.45"/>
      <!-- Carrot nose -->
      <path d="M82 88.2 L94 90.4 L82 92.4 Z" fill="#ff8833"/>
      <!-- Smile -->
      <circle cx="76.5" cy="93.5" r="1.05" fill="#1a2f4d"/>
      <circle cx="79.5" cy="94.9" r="1.05" fill="#1a2f4d"/>
      <circle cx="83.5" cy="94.9" r="1.05" fill="#1a2f4d"/>
      <circle cx="86.5" cy="93.5" r="1.05" fill="#1a2f4d"/>
      <!-- Top hat with red ribbon & snow tuft -->
      <g transform="rotate(-7 82 74)">
        <rect x="67" y="73" width="30" height="4.2" rx="2.1" fill="#172844"/>
        <rect x="72" y="56.5" width="20" height="17" rx="3" fill="#1d3254"/>
        <rect x="72" y="69" width="20" height="4" fill="#e64a5f"/>
        <circle cx="87.5" cy="70.8" r="2" fill="#ffd166"/>
        <path d="M73 57.5 Q79 53.5 85 56.5 Q89 54.5 91.5 57.5 Z" fill="#f3faff"/>
      </g>

      <!-- Soft foreground snowbank -->
      <path d="M12 146 Q56 127 118 136 T222 134 Q246 135 264 142 L264 156 L12 156 Z" fill="url(#wr-snow)"/>
    </svg>
  </div>
</div>

<style>
  .winter-decor {
    position: fixed;
    inset: var(--caption-height) 0 0;
    pointer-events: none;
    z-index: 45;
    overflow: hidden;
  }
  .winter-garland {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 46px;
  }
  .garland-wire {
    position: absolute;
    top: 0;
    left: 0;
    width: 100%;
    height: 32px;
    display: block;
    overflow: visible;
  }
  .garland-bulb {
    position: absolute;
    transform: translateX(-50%) rotate(var(--bulb-tilt));
    transform-origin: top center;
    display: flex;
    flex-direction: column;
    align-items: center;
  }
  .bulb-cap {
    width: 5px;
    height: 4px;
    border-radius: 1.5px 1.5px 0 0;
    background: #1d3631;
  }
  .bulb-glass {
    width: 9px;
    height: 13px;
    border-radius: 46% 46% 50% 50%;
    background: radial-gradient(circle at 35% 32%, #ffffffcc 0%, var(--bulb-color) 48%, var(--bulb-color) 100%);
    box-shadow: 0 0 8px 2px var(--bulb-color), 0 0 18px 4px color-mix(in srgb, var(--bulb-color) 45%, transparent);
    opacity: 0.92;
    animation: garland-twinkle 2.8s ease-in-out var(--bulb-delay) infinite;
  }
  .winter-snow {
    position: absolute;
    inset: 0;
  }
  .snowflake {
    position: absolute;
    top: -16px;
    width: var(--size);
    height: var(--size);
    border-radius: 50%;
    background: radial-gradient(circle, #ffffff 0%, #cceaff88 70%, transparent 100%);
    opacity: var(--alpha);
    will-change: transform;
    animation: snowfall var(--dur) linear var(--delay) infinite;
  }
  .snowflake.crystal {
    width: auto;
    height: auto;
    background: none;
    color: #dff3ff;
    font-size: calc(var(--size) + 4px);
    line-height: 1;
    text-shadow: 0 0 6px #7dd3fc88;
  }
  .winter-scene {
    position: absolute;
    bottom: 0;
    pointer-events: none;
  }
  .winter-scene svg {
    display: block;
    width: 100%;
    height: auto;
    filter: drop-shadow(0 6px 14px #040c1a88);
  }
  .winter-scene-right {
    right: 12px;
    width: 264px;
    opacity: 0.95;
  }
  .winter-scene-left {
    left: 20px;
    width: 210px;
    opacity: 0.92;
  }
  .tree-star {
    filter: drop-shadow(0 0 5px #ffd166cc);
    animation: star-pulse 3.2s ease-in-out infinite;
  }
  .tree-light {
    animation: garland-twinkle 2.4s ease-in-out infinite;
  }
  .tree-light.d1 { animation-delay: 0.55s; }
  .tree-light.d2 { animation-delay: 1.1s; }
  .tree-light.d3 { animation-delay: 1.65s; }
  .sky-sparkle {
    animation: garland-twinkle 3.4s ease-in-out infinite;
  }
  .sky-sparkle.d2 { animation-delay: 1.2s; }
  .sky-sparkle.d3 { animation-delay: 2.1s; }
  @media (max-width: 1230px) {
    .winter-scene-right:not(.login-mode) {
      right: 8px;
      width: 176px;
      opacity: 0.92;
    }
  }
  @media (max-width: 860px), (max-height: 540px) {
    .winter-scene-right:not(.login-mode) { display: none; }
  }
  @media (max-width: 980px) {
    .winter-scene-left,
    .winter-scene-right.login-mode { display: none; }
  }
  @keyframes garland-twinkle {
    0%, 100% {
      opacity: 0.68;
      filter: brightness(0.92);
    }
    50% {
      opacity: 1;
      filter: brightness(1.18);
    }
  }
  @keyframes star-pulse {
    0%, 100% { opacity: 0.85; }
    50% { opacity: 1; }
  }
  @keyframes snowfall {
    0% {
      transform: translate3d(0, -16px, 0) rotate(0deg);
    }
    50% {
      transform: translate3d(var(--drift), 52vh, 0) rotate(180deg);
    }
    100% {
      transform: translate3d(0, 105vh, 0) rotate(360deg);
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .snowflake { animation: none; top: var(--static-y); }
    .bulb-glass, .tree-star, .tree-light, .sky-sparkle { animation: none; }
  }
  @media print {
    .winter-decor { display: none; }
  }
</style>
