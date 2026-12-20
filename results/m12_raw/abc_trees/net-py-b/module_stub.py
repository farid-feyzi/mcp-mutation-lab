class _Mcp:
    def tool(self):
        def deco(fn):
            return fn
        return deco


mcp = _Mcp()
