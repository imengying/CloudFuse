// 编译成普通外部脚本，在样式表之前同步执行，避免深色首屏闪白。
// 注意：不得使用 import / export，否则 Oxc 会按 ES Module 编译并在末尾输出 `export {};`。
;(function () {
  const STORAGE_KEY = 'cloudfuse.appearance.v1'

  let mode: 'light' | 'dark' | 'system' = 'system'
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY)
    const saved: unknown = raw ? JSON.parse(raw) : null
    const value = saved && typeof saved === 'object' && 'mode' in saved ? saved.mode : null
    if (value === 'light' || value === 'dark') mode = value
  } catch {
    /* 读不到就用跟随系统 */
  }

  const theme =
    mode === 'light' || mode === 'dark'
      ? mode
      : window.matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light'

  document.documentElement.dataset.theme = theme
  document.documentElement.style.colorScheme = theme
})()
