"""Pydantic models for request/response validation"""
from datetime import datetime
from typing import Dict, List, Optional, Any

from pydantic import BaseModel, Field, HttpUrl


class Vulnerability(BaseModel):
    """Vulnerability finding model"""
    package_name: str
    current_version: str
    safe_version: str
    severity: str
    cve: str
    cvs_score: Optional[float] = None
    description: Optional[str] = None
    file_path: Optional[str] = None
    package_manager: Optional[str] = None


class ScanRequest(BaseModel):
    """Request model for scan endpoint"""
    repo_url: HttpUrl = Field(
        ...,
        example="https://github.com/Testing-App",
        description="GitHub repository URL to scan"
    )
    github_pat: str = Field(
        ...,
        min_length=1,
        example="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        description="GitHub Personal Access Token (required for private repos, optional for public)"
    )
    assignee: Optional[str] = Field(
        None,
        example="I578056",
        description="Optional assignee identifier"
    )
    dry_run: bool = Field(
        False,
        example=False,
        description="If true, perform scan without making changes"
    )
    
    class Config:
        schema_extra = {
            "example": {
                "repo_url": "https://github.com/Testing-App",
                "github_pat": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "assignee": "I578056",
                "dry_run": False
            }
        }


class ScanResponse(BaseModel):
    """Response model for scan endpoint"""
    repository: str = Field(..., example="owner/repository")
    scan_time: str = Field(..., example="2025-11-19T12:30:00+05:30")
    status: str = Field(..., example="completed")
    total_count: int = Field(..., example=5)
    vulnerabilities: List[Vulnerability] = Field(..., example=[
        {
            "package_name": "lodash",
            "current_version": "4.17.19",
            "safe_version": "4.17.21",
            "severity": "high",
            "cve": "CVE-2021-23337",
            "cvs_score": 7.5,
            "description": "Prototype pollution vulnerability",
            "file_path": "package.json",
            "package_manager": "npm"
        }
    ])
    
    class Config:
        schema_extra = {
            "example": {
                "repository": "owner/repository",
                "scan_time": "2025-11-19T12:30:00+05:30",
                "status": "completed",
                "total_count": 2,
                "vulnerabilities": [
                    {
                        "package_name": "lodash",
                        "current_version": "4.17.19",
                        "safe_version": "4.17.21",
                        "severity": "high",
                        "cve": "CVE-2021-23337",
                        "cvs_score": 7.5,
                        "description": "Prototype pollution vulnerability",
                        "file_path": "package.json",
                        "package_manager": "npm"
                    },
                    {
                        "package_name": "axios",
                        "current_version": "0.21.1",
                        "safe_version": "1.13.2",
                        "severity": "medium",
                        "cve": "CVE-2021-3749",
                        "cvs_score": 6.1,
                        "description": "Server-Side Request Forgery",
                        "file_path": "package.json",
                        "package_manager": "npm"
                    }
                ]
            }
        }


class ScanAndFixRequest(BaseModel):
    """Request model for scan-and-fix endpoint"""
    repo_url: HttpUrl = Field(..., example="https://github.com/owner/repository")
    github_pat: str = Field(..., min_length=1, example="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    jira_server_url: HttpUrl = Field(..., example="https://jira-testconfig.com")
    jira_pat: str = Field(..., min_length=1, example="ATATTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    jira_project_id: str = Field(..., min_length=1, example="RCM")
    jira_assignee_id: Optional[str] = Field(None, example="I578056")
    jira_reporter_id: str = Field(..., min_length=1, example="I578056")
    jira_custom_fields: Optional[Dict[str, Any]] = Field(
        None,
        example={
            "components": [{"name": "CANDIDATE"}],
            "versions": [{"name": "1H2026.1 (2511 SalesDemo)"}],
            "customfield_43740": {"value": "RCM Gravity"},
            "customfield_21441": {"value": "No customer impact"},
            "customfield_10847": {"value": "New"},
            "customfield_43758": [{"value": "BizX"}],
            "customfield_43867": {"value": "No"},
            "customfield_25541": {"value": "{urgency}"}
        },
        description="Optional JIRA custom fields to include in issue creation. Auto-generated fields (project, summary, description, issuetype, priority, labels, assignee) will be automatically added. Use placeholder {urgency} for auto-mapped urgency based on severity."
    )
    assignee: Optional[str] = Field(None, example="I578056")
    dry_run: bool = Field(False, example=False)
    
    class Config:
        schema_extra = {
            "example": {
                "repo_url": "https://github.com/owner/repository",
                "github_pat": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "jira_server_url": "https://jira-testconfig.com",
                "jira_pat": "ATATTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "jira_project_id": "RCM",
                "jira_assignee_id": "I578056",
                "jira_reporter_id": "I578056",
                "jira_custom_fields": {
                    "components": [{"name": "CANDIDATE"}],
                    "versions": [{"name": "1H2026.1 (2511 SalesDemo)"}],
                    "customfield_43740": {"value": "RCM Gravity"},
                    "customfield_21441": {"value": "No customer impact"},
                    "customfield_10847": {"value": "New"},
                    "customfield_43758": [{"value": "BizX"}],
                    "customfield_43867": {"value": "No"},
                    "customfield_25541": {"value": "{urgency}"}
                },
                "assignee": "I578056",
                "dry_run": False
            }
        }


class VulnerabilityResult(BaseModel):
    """Vulnerability result with fix information"""
    package_name: str
    severity: str
    cve: str
    jira_ticket: Optional[str] = None
    pull_request_url: Optional[str] = None
    status: str


class ScanAndFixResponse(BaseModel):
    """Response model for scan-and-fix endpoint"""
    job_id: Optional[str] = Field(None, example="job-123e4567-e89b-12d3-a456-426614174000")
    message: Optional[str] = Field(None, example="Scan and fix job started. Use /api/v1/jobs/job-123e4567-e89b-12d3-a456-426614174000 to check status")
    status: str = Field(..., example="pending")
    status_url: Optional[str] = Field(None, example="/api/v1/jobs/job-123e4567-e89b-12d3-a456-426614174000")
    repository: Optional[str] = Field(None, example="Testing-App")
    scan_time: Optional[str] = Field(None, example="2025-11-19T12:30:00+05:30")
    total_found: Optional[int] = Field(None, example=5)
    total_processed: Optional[int] = Field(None, example=3)
    total_skipped: Optional[int] = Field(None, example=2)
    processing_time: Optional[str] = Field(None, example="45s")
    vulnerabilities: Optional[List[VulnerabilityResult]] = None
    
    class Config:
        schema_extra = {
            "example": {
                "job_id": "job-123e4567-e89b-12d3-a456-426614174000",
                "message": "Scan and fix job started. Use /api/v1/jobs/job-123e4567-e89b-12d3-a456-426614174000 to check status",
                "status": "pending",
                "status_url": "/api/v1/jobs/job-123e4567-e89b-12d3-a456-426614174000"
            }
        }


class JobStatusResponse(BaseModel):
    """Response model for job status endpoint"""
    id: str = Field(..., example="job-123e4567-e89b-12d3-a456-426614174000")
    status: str = Field(..., example="completed")
    repo_url: str = Field(..., example="https://github.com/Testing-App")
    created_at: Optional[str] = Field(None, example="2025-11-19T12:30:00+05:30")
    started_at: Optional[str] = Field(None, example="2025-11-19T12:30:05+05:30")
    completed_at: Optional[str] = Field(None, example="2025-11-19T12:35:00+05:30")
    result: Optional[Dict] = None
    
    class Config:
        schema_extra = {
            "example": {
                "id": "job-123e4567-e89b-12d3-a456-426614174000",
                "status": "completed",
                "repo_url": "https://github.com/Testing-App",
                "created_at": "2025-11-19T12:30:00+05:30",
                "started_at": "2025-11-19T12:30:05+05:30",
                "completed_at": "2025-11-19T12:35:00+05:30",
                "result": {
                    "repository": "Testing-App",
                    "total_found": 5,
                    "total_processed": 3,
                    "vulnerabilities": [
                        {
                            "package_name": "lodash",
                            "severity": "high",
                            "cve": "CVE-2021-23337",
                            "jira_ticket": "RCM-123456",
                            "pull_request_url": "https://github.com/Testing-App/pull/123",
                            "status": "created"
                        }
                    ]
                }
            }
        }


class JobSummary(BaseModel):
    """Job summary for listing"""
    id: str
    repo_url: str
    status: str
    created_at: Optional[str] = None
    completed_at: Optional[str] = None


class PaginationInfo(BaseModel):
    """Pagination information"""
    page: int
    limit: int
    total: int
    total_pages: int


class JobsListResponse(BaseModel):
    """Response model for jobs list endpoint"""
    jobs: List[JobSummary]
    pagination: PaginationInfo


class ServiceHealthResponse(BaseModel):
    """Health check response"""
    status: str
    version: str
    timestamp: str


class ServiceStatusResponse(BaseModel):
    """Service status response"""
    service: str
    status: str
    version: str
    uptime: str
    services: Dict[str, str]

