<script>
  const bulbs = Array.from({ length: 18 }, (_, i) => {
    const colors = ['#ffd166', '#ff5d73', '#64d2ff', '#5ee6a8', '#ffb74d'];
    const t = (i + 0.5) / 18;
    const x = t * 1000;
    // Gentle double swag along the top edge
    const wave = Math.sin(t * Math.PI * 4);
    const y = 10 + Math.abs(wave) * 14;
    return {
      x: Math.round(x),
      y: Math.round(y),
      color: colors[i % colors.length],
      delay: ((i % 5) * 0.45).toFixed(2),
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
    <svg viewBox="0 0 1000 42" preserveAspectRatio="none" class="garland-svg">
      <path
        d="M0 6 Q125 32 250 10 T500 10 T750 10 T1000 6"
        fill="none"
        stroke="#274b44"
        stroke-width="2.2"
        opacity="0.85"
      />
      {#each bulbs as b}
        <g class="bulb-group" style="--bulb-color:{b.color}; --bulb-delay:{b.delay}s">
          <rect x={b.x - 2} y={b.y - 2} width="4" height="4" rx="1" fill="#1d3530"/>
          <circle cx={b.x} cy={b.y + 7} r="10" class="bulb-glow"/>
          <ellipse cx={b.x} cy={b.y + 7} rx="3.8" ry="5.5" class="bulb-core"/>
        </g>
      {/each}
    </svg>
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
    height: 40px;
  }
  .garland-svg {
    width: 100%;
    height: 40px;
    display: block;
    overflow: visible;
  }
  .bulb-glow {
    fill: var(--bulb-color);
    opacity: 0.22;
    animation: garland-twinkle 2.8s ease-in-out var(--bulb-delay) infinite;
  }
  .bulb-core {
    fill: var(--bulb-color);
    opacity: 0.92;
    animation: garland-core 2.8s ease-in-out var(--bulb-delay) infinite;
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
    0%, 100% { opacity: 0.14; }
    50% { opacity: 0.36; }
  }
  @keyframes garland-core {
    0%, 100% { opacity: 0.72; }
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
    .bulb-glow, .bulb-core { animation: none; }
  }
  @media print {
    .winter-decor { display: none; }
  }
</style>
