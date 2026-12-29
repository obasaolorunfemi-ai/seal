// Marks the page as script enabled before it is drawn, so the scroll effects can start from the right state.
document.documentElement.classList.add('js');

// The tab icon follows the browser's light or dark setting. Browsers disagree about doing this from the page's
// own markup (some ignore the setting, some never update), so the right picture is put in place here.
const dark = matchMedia('(prefers-color-scheme: dark)');
const tabIcon = () => {
  document.querySelectorAll('link[rel="icon"]').forEach((l) => l.remove());
  const l = document.createElement('link');
  l.rel = 'icon'; l.type = 'image/png'; l.sizes = '64x64'; l.href = dark.matches ? '/favicon-dark.png?v=2' : '/favicon-light.png?v=2';
  document.head.appendChild(l);
};
dark.addEventListener('change', tabIcon);
tabIcon();
