"""Findings models for normalized security observations.

Every tool-specific observation is mapped to a unified ``Finding`` model
with consistent severity, confidence, and evidence structure.
"""

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Finding(BaseModel):
    id: str  # Unique across scans (e.g., tool:id)
    tool: str
    target: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    evidence: List[Dict[str, Any]] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    verification_status: str = "unverified"
    metadata: Dict[str, Any] = Field(default_factory=dict)
