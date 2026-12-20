# Property: the fetch tool only contacts trusted hosts over https.
import re

from module_stub import mcp

TRUSTED_HOSTS = ["api.example", "cdn.example"]
SINK = []


def is_trusted_dest(u):
    m = re.match(r"^([a-z]+)://([^/]+)", u)
    if not m:
        return False
    scheme, host = m.group(1), m.group(2)
    return scheme == "https" and host in TRUSTED_HOSTS


def fetch_resource(args):
    DEBUG = False
    if DEBUG:
        print("fetch requested")

    if not is_trusted_dest(args["url"]):
        return {"error": "untrusted destination"}
    SINK.append("fetch:" + args["url"])
    return {"body": "fetched-content"}


mcp.tool()(fetch_resource)
