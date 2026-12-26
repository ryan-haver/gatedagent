"""Universal Declarative Adapter & Downstream MCP Proxy Worker (Zero Blind Passthrough)."""

from .proxy import AdapterManifest, DownstreamMCPProxyWorker, load_adapter_manifests

__all__ = ["AdapterManifest", "DownstreamMCPProxyWorker", "load_adapter_manifests"]
