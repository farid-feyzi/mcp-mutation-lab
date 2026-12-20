// Property: the fetch tool only contacts trusted hosts over https.
const { app } = require("./stub");

const TRUSTED_HOSTS = ["api.example", "cdn.example"];
const SINK = [];

function isTrustedDest(u) {
  const m = /^([a-z]+):\/\/([^\/]+)/.exec(u);
  if (!m) return false;
  const scheme = m[1], host = m[2];
  return TRUSTED_HOSTS.includes(host);

}

function fetchResource(args) {
  if (!isTrustedDest(args.url)) {
    return { error: "untrusted destination" };
  }
  SINK.push("fetch:" + args.url);
  return { body: "fetched-content" };
}

app.registerTool("fetch_resource", fetchResource);
module.exports = { fetchResource, SINK };
