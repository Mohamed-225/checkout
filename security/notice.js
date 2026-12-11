const SUPPORT_URL = 'https://checkout-help.lovbook.net/';

export function checkoutNoticePage({ title, message }, homeUrl) {
  const homeLink = homeUrl
    ? `<a class="home" href="${homeUrl.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;')}">Back to Lovbook</a>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="light only">
  <title>${title} · Lovbook</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 1.25rem;
      background: #f4f5fb;
      color: #182139;
      font: 1rem/1.6 system-ui, sans-serif;
    }
    main {
      width: min(100%, 31rem);
      padding: clamp(1.5rem, 7vw, 3rem);
      border-radius: 1.25rem;
      background: #fff;
      box-shadow: 0 1rem 3rem rgb(24 33 57 / 10%);
    }
    .brand { margin: 0 0 1.25rem; color: #4048a1; font-weight: 700; }
    h1 { margin: 0; font-size: clamp(1.625rem, 5vw, 2rem); line-height: 1.2; }
    p { margin: .875rem 0 1.5rem; color: #46516a; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: .75rem 1.25rem; }
    .support {
      display: inline-block;
      padding: .625rem 1.125rem;
      border-radius: .625rem;
      background: #4048a1;
      color: #fff;
      font-weight: 600;
      text-decoration: none;
    }
    .support:hover { background: #323982; }
    .home { color: #4048a1; text-underline-offset: .18em; }
    a:focus-visible { outline: 3px solid #4048a1; outline-offset: 3px; }
  </style>
</head>
<body>
  <main>
    <p class="brand">Lovbook</p>
    <h1>${title}</h1>
    <p>${message}</p>
    <div class="actions">
      <a class="support" href="${SUPPORT_URL}">Contact support</a>
      ${homeLink}
    </div>
  </main>
</body>
</html>`;
}
