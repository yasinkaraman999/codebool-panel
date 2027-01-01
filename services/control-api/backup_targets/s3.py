"""S3/MinIO target backed by the shared rclone transport.

Kept as a module-level shim so existing imports (`from backup_targets import
S3Target`) and `target.name = "s3"` configs keep working after the provider
implementation moved to `rclone.py`.
"""
from __future__ import annotations

from .rclone import S3Target

__all__ = ['S3Target']
