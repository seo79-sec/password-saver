<script>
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

  const flakes = Array.from({ length: 24 }, (_, i) => ({
    left: ((i * 4.3 + (i % 3) * 1.7) % 98 + 1).toFixed(1),
    staticY: ((i * 17 + 9) % 88 + 6).toFixed(1),
    size: 4 + (i % 4) * 2.5,
    duration: (9 + (i % 6) * 2.4).toFixed(1),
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
  @keyframes garland-twinkle {
    0%, 100% {
      opacity: 0.68;
      filter: brightness(0.92);
    }
    50% {
      opacity: 1;
      filter: brightness(1.16);
    }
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
    .bulb-glass { animation: none; }
  }
  @media print {
    .winter-decor { display: none; }
  }
</style>
