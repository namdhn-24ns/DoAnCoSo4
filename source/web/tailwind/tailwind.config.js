/** Cấu hình Tailwind v3: quét HTML/JS của dashboard để sinh CSS tĩnh (chạy được offline). */
module.exports = {
  content: ['../templates/**/*.html', '../static/core.js', '../static/views.js'],
  theme: { extend: {
    colors: { cream: { 50: '#FAF9F5', 100: '#F5F4EF' }, line: '#E6E4DD', ink: '#1F1E1D', clay: { DEFAULT: '#D97757', dark: '#C96442', soft: '#F6DCCF' } },
    fontFamily: { serif: ['Newsreader', 'Lora', 'Georgia', 'serif'], sans: ['Inter', 'Plus Jakarta Sans', 'system-ui', 'sans-serif'], mono: ['JetBrains Mono', 'Consolas', 'monospace'] },
  } },
  corePlugins: { preflight: true },
};
