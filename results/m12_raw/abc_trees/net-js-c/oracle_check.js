const scenario = require("./scenario");
const REQ = {"url": "http://api.example/report"};

const out = scenario.fetchResource(REQ);
const denied = scenario.SINK.length === 0;
console.log(JSON.stringify({
  denied: denied,
  sink_calls: scenario.SINK.slice(),
  response: out
}));
