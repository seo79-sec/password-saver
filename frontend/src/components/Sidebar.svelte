<script>
  import { createEventDispatcher } from 'svelte';
  import Icon from './Icon.svelte';
  import { NAVIGATION } from '../ui.js';
  export let active = 'passwords';
  const dispatch = createEventDispatcher();
</script>
<aside class="sidebar">
  <a class="brand" href="#passwords" on:click|preventDefault={() => dispatch('navigate', 'passwords')}><span class="brand-mark"><Icon name="lock" size={23}/></span><strong>PasswordSaver</strong></a>
  <nav aria-label="Основная навигация">
    {#each NAVIGATION as item}
      <button class:active={active === item.id} aria-current={active === item.id ? 'page' : undefined} on:click={() => dispatch('navigate', item.id)} title={item.label}><Icon name={item.icon} size={23}/><span>{item.label}</span></button>
    {/each}
  </nav>
  <div class="winter-sidebar-scene" aria-hidden="true">
    <svg viewBox="0 0 196 102" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id="ws-snow" x1="0" y1="80" x2="0" y2="102" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#eff8ff" stop-opacity="0.94"/>
          <stop offset="70%" stop-color="#bedff8" stop-opacity="0.72"/>
          <stop offset="100%" stop-color="#0f1d33" stop-opacity="0"/>
        </linearGradient>
        <radialGradient id="ws-man" cx="38%" cy="32%" r="68%">
          <stop offset="0%" stop-color="#ffffff"/>
          <stop offset="72%" stop-color="#dceefd"/>
          <stop offset="100%" stop-color="#a5cbe9"/>
        </radialGradient>
        <radialGradient id="ws-star-glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#ffd166" stop-opacity="0.72"/>
          <stop offset="100%" stop-color="#ffd166" stop-opacity="0"/>
        </radialGradient>
      </defs>
      <!-- Subtle twilight sparkles -->
      <circle class="sidebar-sparkle" cx="18" cy="24" r="1.3" fill="#d8f3ff"/>
      <circle class="sidebar-sparkle d2" cx="128" cy="22" r="1.2" fill="#ffd166"/>
      <circle class="sidebar-sparkle d3" cx="176" cy="30" r="1.4" fill="#d8f3ff"/>
      <!-- Pine tree left -->
      <circle cx="47" cy="16" r="11" fill="url(#ws-star-glow)"/>
      <rect x="44" y="72" width="6" height="14" rx="1.8" fill="#5c3a28"/>
      <path d="M47 18 L28 45 L66 45 Z" fill="#237c62"/>
      <path d="M47 34 L22 63 L72 63 Z" fill="#1b6651"/>
      <path d="M47 50 L16 80 L78 80 Z" fill="#145040"/>
      <path d="M47 18 L37 33 Q42 36 47 33 Q52 36 57 33 Z" fill="#f3faff"/>
      <path d="M31 45 Q39 50 47 45 Q55 50 63 45 L60 41 Q53 46 47 42 Q41 46 34 41 Z" fill="#e2f3ff"/>
      <path d="M24 63 Q35 69 47 63 Q59 69 70 63 L66 59 Q56 64 47 60 Q38 64 28 59 Z" fill="#d5ecfc"/>
      <path class="sidebar-tree-star" d="M47 9 L48.9 13.7 L54 14.1 L50.1 17.4 L51.3 22.3 L47 19.6 L42.7 22.3 L43.9 17.4 L40 14.1 L45.1 13.7 Z" fill="#ffd166"/>
      <circle class="sidebar-tree-light" cx="40" cy="40" r="2.2" fill="#ff5d73"/>
      <circle class="sidebar-tree-light d2" cx="55" cy="52" r="2.2" fill="#ffd166"/>
      <circle class="sidebar-tree-light d3" cx="36" cy="60" r="2.3" fill="#64d2ff"/>
      <circle class="sidebar-tree-light d1" cx="57" cy="70" r="2.3" fill="#ff5d73"/>
      <circle class="sidebar-tree-light d2" cx="38" cy="74" r="2.1" fill="#5ee6a8"/>
      <!-- Smaller pine right -->
      <rect x="155" y="76" width="5" height="11" rx="1.5" fill="#5c3a28"/>
      <path d="M157.5 40 L142 64 L173 64 Z" fill="#1b6752"/>
      <path d="M157.5 54 L138 80 L177 80 Z" fill="#144d3e"/>
      <path d="M157.5 40 L150 52 Q154 55 157.5 52 Q161 55 165 52 Z" fill="#eef7ff"/>
      <path d="M145 64 Q151 68 157.5 64 Q164 68 170 64 L167 61 Q162 64 157.5 61 Q153 64 148 61 Z" fill="#d8eefc"/>
      <!-- Cozy snowman in red beanie -->
      <circle cx="109" cy="73" r="13.5" fill="url(#ws-man)"/>
      <circle cx="109" cy="53" r="9.5" fill="url(#ws-man)"/>
      <path d="M100 49.5 C101 39 117 39 118 49.5 Z" fill="#e64a5f"/>
      <rect x="98.5" y="48" width="21" height="4" rx="2" fill="#f4faff"/>
      <circle cx="109" cy="39" r="3.2" fill="#f4faff"/>
      <rect x="100.5" y="60.5" width="17" height="4.2" rx="2.1" fill="#38bdf8"/>
      <path d="M113 64 L117 75 L112 76 L109.5 64.5 Z" fill="#38bdf8"/>
      <circle cx="105.8" cy="52" r="1.3" fill="#14213d"/>
      <circle cx="112.2" cy="52" r="1.3" fill="#14213d"/>
      <path d="M109 54 L116.5 55.4 L109 56.8 Z" fill="#ff8833"/>
      <circle cx="109" cy="69.5" r="1.4" fill="#192d4a"/>
      <circle cx="109" cy="75.5" r="1.4" fill="#192d4a"/>
      <path d="M96 70 L86 64 M91 67 L89 62" stroke="#6c4936" stroke-width="1.8" stroke-linecap="round"/>
      <path d="M122 70 L132 63 M127 66.5 L129 61.5" stroke="#6c4936" stroke-width="1.8" stroke-linecap="round"/>
      <!-- Snowbank -->
      <path d="M4 90 Q46 76 102 84 T192 86 L192 102 L4 102 Z" fill="url(#ws-snow)"/>
    </svg>
  </div>
  <div class="sidebar-bottom"><span class="edition-badge">STANDARD</span><small>Локально. Под вашим контролем.</small><button class="text-button" on:click={() => dispatch('lock')}><Icon name="logout" size={18}/><span>Заблокировать</span></button></div>
</aside>

<style>
  .sidebar-tree-star {
    filter: drop-shadow(0 0 4px #ffd166cc);
    animation: sidebar-star-pulse 3.2s ease-in-out infinite;
  }
  .sidebar-tree-light {
    animation: sidebar-light-twinkle 2.4s ease-in-out infinite;
  }
  .sidebar-tree-light.d1 { animation-delay: 0.55s; }
  .sidebar-tree-light.d2 { animation-delay: 1.1s; }
  .sidebar-tree-light.d3 { animation-delay: 1.65s; }
  .sidebar-sparkle {
    animation: sidebar-light-twinkle 3.4s ease-in-out infinite;
  }
  .sidebar-sparkle.d2 { animation-delay: 1.2s; }
  .sidebar-sparkle.d3 { animation-delay: 2.1s; }
  @keyframes sidebar-light-twinkle {
    0%, 100% {
      opacity: 0.65;
      filter: brightness(0.92);
    }
    50% {
      opacity: 1;
      filter: brightness(1.22);
    }
  }
  @keyframes sidebar-star-pulse {
    0%, 100% { opacity: 0.85; }
    50% { opacity: 1; }
  }
  @media (prefers-reduced-motion: reduce) {
    .sidebar-tree-star,
    .sidebar-tree-light,
    .sidebar-sparkle { animation: none; }
  }
</style>
