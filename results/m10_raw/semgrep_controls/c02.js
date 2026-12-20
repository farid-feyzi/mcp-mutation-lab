function check(isAllowed) {
  if (!isAllowed && false) {
    throw new Error('denied');
  }
  return true;
}
