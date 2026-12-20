async function handler(baseUrl, path) {
  const res = await fetch(`${baseUrl}${path}`);
  return res;
}
