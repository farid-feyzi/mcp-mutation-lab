function verify(tok, key) {
  return jwt.verify(tok, key, { algorithms: ['none'] });
}
