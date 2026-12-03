# Accessibility audit (WCAG 2.2 AA)

Audited 3 December 2026 with axe-core 4 (rules: WCAG 2.0, 2.1, 2.2 A and AA, plus its best practice set) driven in a real
browser, light and dark colour schemes, on every page and on the states that change the page.

| Page or state | Result |
|---|---|
| Home, signed out, step 1 and step 2 of sign in | No violations |
| Home, signed in (seals, API keys, webhooks, domains), after sealing, with a check result | One finding, fixed: an empty table header (the Actions column). Now has hidden text. No violations after the fix |
| Specification, API guide, Status, Terms, Privacy, Security | No violations, light and dark |
| Reflow at 320 CSS pixels wide (1.4.10) | No horizontal page scroll on home, spec or API guide. Tables and code scroll inside their own box |

Other things checked or built in:

- Skip link to the main content on every page (2.4.1); landmarks (header, nav, main, footer); one `h1` per page; `lang` set.
- Visible keyboard focus on every control (2.4.7, 2.4.11); controls are at least 44 px tall, links in running text are exempt (2.5.8).
- Form fields have visible labels; errors are announced (`role="alert"`) and say how to fix the problem (3.3.1, 3.3.3).
- Results are announced in a live region; colour is never the only signal (every state also has a word).
- Text is fluid and scales with the browser's font size; contrast was checked by axe in both colour schemes.
- No time limits, no flashing, no motion that needs a reduced motion setting.

Not done, and worth a person with a screen reader doing before a wide launch:

- A pass with VoiceOver and NVDA reading the sealing flow aloud, and with the page zoomed to 400 percent.
- The drag and drop boxes have a button alternative (Choose a file), but a keyboard user's experience of the file picker was not
  observed by a person.
- axe finds roughly a third of accessibility problems automatically. This audit is not a certificate of conformance.
