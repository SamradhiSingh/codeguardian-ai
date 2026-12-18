"""Report storage: Azure Blob Storage when configured, otherwise a local folder (data/reports)."""
from __future__ import annotations

from pathlib import Path

from .config import get_settings
from .log import get_logger

log = get_logger("storage")


class ReportStore:
    def __init__(self):
        s = get_settings()
        self.container = None
        if s.blob_connection_string or s.blob_account_url:
            from azure.storage.blob import BlobServiceClient

            if s.blob_connection_string:
                svc = BlobServiceClient.from_connection_string(s.blob_connection_string)
            else:
                from azure.identity import DefaultAzureCredential

                svc = BlobServiceClient(s.blob_account_url, credential=DefaultAzureCredential())
            self.container = svc.get_container_client(s.report_container)
            try:
                self.container.create_container()
            except Exception:
                pass  # already exists
            log.info("Reports stored in Azure Blob container '%s'", s.report_container)
        self.local_root = s.data_dir / "reports"
        self.local_root.mkdir(parents=True, exist_ok=True)

    @property
    def backend(self) -> str:
        return "azure-blob" if self.container else "local-folder"

    def save(self, scan_id: str, name: str, data: bytes, content_type: str) -> str:
        if self.container:
            from azure.storage.blob import ContentSettings

            blob = self.container.get_blob_client(f"{scan_id}/{name}")
            blob.upload_blob(data, overwrite=True, content_settings=ContentSettings(content_type=content_type))
            return blob.url
        path = self.local_root / scan_id / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return str(path)

    def read(self, scan_id: str, name: str) -> bytes | None:
        if self.container:
            try:
                return self.container.get_blob_client(f"{scan_id}/{name}").download_blob().readall()
            except Exception:
                return None
        path: Path = self.local_root / scan_id / name
        return path.read_bytes() if path.exists() else None
