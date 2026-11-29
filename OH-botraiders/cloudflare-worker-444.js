// Cloudflare Worker — kills bot registrations on obsidianhost.net
// Deploy: CF dashboard -> Workers & Pages -> Create Worker -> paste -> Deploy
// Then add route: *obsidianhost.net/* (it only acts on POSTs to register-ish paths)
//
// Signature: every spam account carried "* * *" or a URL in the name field.
// Returns 444 (nginx-style connection reset) for matches.

const TARGET = /register|signup|checkout|order|cart/i;
const RAW_KILL = /%2A(?:\+|%20)%2A(?:\+|%20)%2A|go-bv\.php/i; // "* * *" urlencoded + the redirector script

export default {
  async fetch(request) {
    if (request.method === 'POST') {
      const url = new URL(request.url);
      if (TARGET.test(url.pathname)) {
        const body = await request.clone().text();

        // fast path: raw body still urlencoded
        if (RAW_KILL.test(body)) {
          return new Response(null, { status: 444 });
        }

        // decoded check: any field literally containing "* * *",
        // or a URL inside a name-ish field
        const ct = request.headers.get('content-type') || '';
        if (ct.includes('application/x-www-form-urlencoded')) {
          try {
            const params = new URLSearchParams(body);
            for (const [key, val] of params) {
              if (val.includes('* * *')) {
                return new Response(null, { status: 444 });
              }
              if (/name/i.test(key) && /https?:\/\//i.test(val)) {
                return new Response(null, { status: 444 });
              }
            }
          } catch (e) { /* malformed body — let origin deal with it */ }
        }
      }
    }
    return fetch(request);
  },
};
