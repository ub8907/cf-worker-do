export function healthRoute() {
  return new Response('{"ok":true}', {
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}
