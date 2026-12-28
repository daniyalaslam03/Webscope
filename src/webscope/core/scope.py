from pydantic import BaseModel, Field
from typing import List, Optional

class ScanScope(BaseModel):
    target: str
    allowed_subdomains: bool = True
    exclude_hosts: List[str] = Field(default_factory=list)
    exclude_paths: List[str] = Field(default_factory=list)
    max_rate: Optional[int] = None
    timeout: int = 300
