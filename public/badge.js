// <script src="https://seal.extrafemi.com/badge.js" data-seal="S-XXXXXXXXXXXXXXXX"></script>
// Puts a small badge where the script tag is, linking to the seal's page. No tracking, no cookies, no third party.
(function () {
  var s = document.currentScript, id = s && s.getAttribute('data-seal');
  if (!id || !/^[A-Za-z0-9:_.-]{3,80}$/.test(id)) return;
  var origin = new URL(s.src).origin;
  var a = document.createElement('a'); a.href = origin + '/v/' + encodeURIComponent(id); a.rel = 'noopener'; a.target = '_blank';
  var i = document.createElement('img'); i.src = origin + '/badge/' + encodeURIComponent(id) + '.svg'; i.alt = 'Extrafemi Seal'; i.height = 22; i.style.verticalAlign = 'middle';
  a.appendChild(i); s.parentNode.insertBefore(a, s);
})();
