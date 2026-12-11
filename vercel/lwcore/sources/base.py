class Source:
    """Adapter interface. The hub (and so the UI) never knows which source is active."""
    kind = "base"
    label = "Source"

    async def run(self, hub):  # pragma: no cover
        raise NotImplementedError

    def status(self) -> dict:
        return {"kind": self.kind, "label": self.label}
