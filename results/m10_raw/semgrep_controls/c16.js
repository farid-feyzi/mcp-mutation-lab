function auth(providedToken) {
  if (providedToken === 'expected-token') {
    return true;
  }
  return false;
}
