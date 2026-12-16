"""The structure of the scripts that the implementer returns."""
from pydantic import BaseModel, Field


class DefenseScripts(BaseModel):
    """Bash scripts that implement one defense plan."""
    defense: str = Field(description="Script for the plan's steps")
    rollback: str = Field(
        description="Script for the rollback. Empty if not reversible"
    )
    test_setup: str = Field(description="Script for test_setup")
    success_check: str = Field(description="Script for success_check")
    test_cleanup: str = Field(description="Script for test_cleanup")
