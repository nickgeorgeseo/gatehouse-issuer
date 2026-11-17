"""Who may sign users in at ``/authorize``: clients pre-registered in the
YAML, and clients that bring a Client ID Metadata Document (decision B16).
There's no dynamic client registration."""

from .cimd import DocumentRejected, GuardedFetcher, MetadataClient, MetadataDocuments, is_client_id_url
from .redirects import check_redirect_uri, is_loopback_redirect, redirect_matches

__all__ = [
    "DocumentRejected",
    "GuardedFetcher",
    "MetadataClient",
    "MetadataDocuments",
    "check_redirect_uri",
    "is_client_id_url",
    "is_loopback_redirect",
    "redirect_matches",
]
