export type Theme = 'auto' | 'light' | 'dark'
export const themes = { auto: '跟随系统', light: '浅色', dark: '深色' } as const
const key = 'ferrite.theme'
const system = window.matchMedia('(prefers-color-scheme: dark)')

function parse(value: string | null): Theme {
  return value === 'light' || value === 'dark' ? value : 'auto'
}

function initial(): Theme {
  try {
    return parse(localStorage.getItem(key))
  } catch {
    return 'auto'
  }
}

class Appearance {
  mode = $state<Theme>(initial())
  dark = $state(system.matches)

  apply(mode: Theme) {
    this.mode = mode
    this.dark = mode === 'auto' ? system.matches : mode === 'dark'
    document.documentElement.dataset.theme = this.dark ? 'dark' : 'light'
  }

  select(mode: Theme) {
    this.apply(mode)
    try {
      localStorage.setItem(key, mode)
    } catch {
      // 无存储权限时保留本次页面的选择。
    }
  }
}

export const theme = new Appearance()
theme.apply(theme.mode)
system.addEventListener('change', () => {
  if (theme.mode === 'auto') theme.apply('auto')
})
window.addEventListener('storage', (event) => {
  if (event.key === key || event.key === null) theme.apply(parse(event.newValue))
})
