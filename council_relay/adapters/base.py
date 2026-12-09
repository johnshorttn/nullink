"""Shared reply type for synchronous adapters."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Reply:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model: str = ""
    provider: str = ""
