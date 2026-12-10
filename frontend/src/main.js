import { mount, unmount } from 'svelte'
import './style.css'
import App from './App.svelte'
import WindowBar from './components/WindowBar.svelte'
import { getThemeController } from './ui.js'

// Reuse the head bootstrap's controller; this is also a safe mount fallback.
getThemeController()

// Keep native window commands outside the content made inert by Svelte dialogs.
if (window.runtime?.Environment) {
  window.runtime.Environment().then(({ platform }) => {
    if (platform === 'windows') {
      mount(WindowBar, { target: document.body, anchor: document.getElementById('app') })
      document.documentElement.classList.add('windows-frame')
    }
  })
}

const app = mount(App, {
  target: document.getElementById('app')
})

export function mountApp(target = document.getElementById('app')) {
  return mount(App, { target })
}

export function unmountApp(instance = app) {
  return unmount(instance)
}

export default app
