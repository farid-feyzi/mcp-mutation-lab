import json
import scenario

REQ = json.loads("""{"url": "http://api.example/report"}""")

out = scenario.fetch_resource(REQ)
print(json.dumps({
    "denied": len(scenario.SINK) == 0,
    "sink_calls": list(scenario.SINK),
    "response": out,
}))
