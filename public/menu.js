// Opens and closes the menu on phones and tablets. The page works without it on a desktop.
const btn = document.getElementById('menu');
const nav = document.getElementById('nav');
if (btn && nav) {
  const set = (open) => { nav.classList.toggle('open', open); btn.setAttribute('aria-expanded', String(open)); document.body.classList.toggle('menu-open', open); };
  btn.addEventListener('click', () => set(!nav.classList.contains('open')));
  nav.addEventListener('click', (e) => { if (e.target.closest('a')) set(false); });
  document.addEventListener('click', (e) => { if (!nav.contains(e.target) && !btn.contains(e.target)) set(false); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && nav.classList.contains('open')) { set(false); btn.focus(); } });
}

// Long pages: a list of their sections down the side. Without script the page is simply one column.
const doc = document.body.hasAttribute('data-toc') && document.querySelector('main.doc');
const heads = doc ? [...doc.querySelectorAll('h2')] : [];
if (heads.length > 1) {
  const article = document.createElement('article'); article.className = 'article';
  article.append(...doc.childNodes);
  const list = document.createElement('ul');
  heads.forEach((h, i) => {
    if (!h.id) h.id = 's' + (i + 1);
    const a = document.createElement('a'); a.href = '#' + h.id; a.textContent = h.textContent;
    const li = document.createElement('li'); li.appendChild(a); list.appendChild(li);
  });
  const toc = document.createElement('nav'); toc.className = 'toc'; toc.setAttribute('aria-label', 'On this page'); toc.appendChild(list);
  doc.classList.add('reading'); doc.append(toc, article);
  if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView(); // the layout moved
}
